"""Session-local security policies and custom synthetic missions for DroneIQ."""
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from uuid import uuid4
import json
import math
import re

import config as cfg
from models import VideoFrame, Telemetry
from pipeline import DroneIQPipeline
from security import SecurityEngine


@dataclass(frozen=True)
class SecurityPolicy:
    loitering_seconds: int = cfg.LOITERING_THRESHOLD_SECONDS
    low_battery: int = cfg.LOW_BATTERY_THRESHOLD
    critical_battery: int = cfg.CRITICAL_BATTERY_THRESHOLD
    min_altitude: int = cfg.MIN_SAFE_ALTITUDE
    repeated_entries: int = cfg.REPEATED_ENTRY_THRESHOLD
    restricted_monitoring: bool = True

    def __post_init__(self):
        if not 30 <= self.loitering_seconds <= 600:
            raise ValueError('Loitering threshold must be 30–600 seconds.')
        if not 0 <= self.critical_battery < self.low_battery <= 100:
            raise ValueError('Critical battery must be lower than low battery.')
        if not 0 <= self.min_altitude <= 120 or not 2 <= self.repeated_entries <= 10:
            raise ValueError('Invalid altitude or entry threshold.')


class PolicySecurityEngine(SecurityEngine):
    """Reuse incident lifecycle management; evaluate rules against an immutable policy."""
    def __init__(self, policy=None):
        super().__init__()
        self.policy = policy or SecurityPolicy()

    def evaluate_frame(self, frame, memory):
        if self.mission_id is None:
            self.mission_id = frame.mission_id
        if frame.mission_id != self.mission_id:
            raise ValueError('SecurityEngine cannot mix missions.')
        p = self.policy
        t = frame.telemetry
        changed, triggered = [], set()
        night = self.is_after_hours(frame.timestamp)

        def trigger(rule, title, description, zone, recommendation, score, factors, obj=None, evidence=None):
            track = obj.track_id if obj else None
            triggered.add((rule, track or t.drone_id))
            changed.append(self.create_or_update_alert(frame=frame, rule_name=rule, title=title,
                description=description, zone=zone, recommendation=recommendation, risk_score=score,
                track_id=track, risk_factors=factors, evidence_frames=evidence))

        for obj in frame.objects:
            state = memory.get_object(obj.track_id)
            if state is None:
                continue
            restricted = cfg.PROPERTY_ZONES.get(obj.zone, {}).get('restricted', False)
            repeated = state.entry_count >= p.repeated_entries
            loitering = obj.object_type == 'person' and obj.zone == 'main_gate' and state.dwell_seconds >= p.loitering_seconds
            score, factors = self.calculate_risk(after_hours=night, restricted_zone=restricted,
                loitering=loitering, repeated_activity=repeated)
            if loitering and night:
                trigger('NIGHT_LOITERING', 'Nighttime loitering detected',
                    f'{obj.label} observed near Main Gate for {state.dwell_seconds:.0f} seconds during restricted hours (policy: {p.loitering_seconds} s).',
                    obj.zone, 'Request security personnel to verify the activity and review evidence.', max(score,60), factors,obj,state.evidence_frames)
            if p.restricted_monitoring and restricted and obj.object_type == 'person' and obj.authorized is not True:
                trigger('RESTRICTED_ZONE','Restricted-zone presence',f'{obj.label} detected inside a restricted area without confirmed authorization.',obj.zone,
                    'Verify authorization and request a security review.',max(score,60),factors,obj,state.evidence_frames)
            entering = obj.object_type in cfg.VEHICLE_TYPES and obj.activity == 'entering' and obj.zone == 'main_gate'
            if entering and night:
                trigger('AFTER_HOURS_ENTRY','After-hours vehicle entry',f'{obj.label} entering the property during restricted hours.',obj.zone,
                    'Verify the vehicle against the approved access schedule.',max(score,35),factors,obj,state.evidence_frames)
            if entering and repeated:
                trigger('REPEATED_ENTRY','Repeated vehicle visit',f'{obj.label} has entered the property {state.entry_count} times (policy: {p.repeated_entries} visits).',obj.zone,
                    'Review the visit history if required. Repeated visits alone do not establish a security threat.',max(score,20),factors,obj,state.evidence_frames)
        if t.battery <= p.low_battery:
            critical = t.battery <= p.critical_battery
            trigger('BATTERY_LOW','Critical drone battery' if critical else 'Low drone battery',
                f'Drone battery is {t.battery:.1f}% (low: {p.low_battery}%, critical: {p.critical_battery}%).',t.zone,
                'Notify the operator and recommend return-to-dock according to the approved flight safety procedure.',95 if critical else 70,['Battery below configured threshold'])
        if t.altitude < p.min_altitude and t.status == 'PATROLLING':
            trigger('LOW_ALTITUDE','Low patrol altitude',f'Drone altitude is {t.altitude:.1f} m (policy: {p.min_altitude} m).',t.zone,
                'Request operator verification of altitude and nearby obstacles.',70,['Altitude below configured threshold'])
        if self.last_telemetry_time is not None:
            gap = (t.timestamp-self.last_telemetry_time).total_seconds()
            if gap > cfg.TELEMETRY_TIMEOUT_SECONDS:
                trigger('TELEMETRY_GAP','Telemetry interruption detected',f'A telemetry gap of {gap:.0f} seconds was detected.',t.zone,
                    'Review the communication link and verify drone status.',75,['Telemetry interval exceeded'])
        self.last_telemetry_time = t.timestamp
        for key in list(self.active_incidents):
            if key not in triggered:
                alert = self.alerts[self.active_incidents.pop(key)]
                alert.status = 'CONDITION_CLEARED'
                alert.resolved_at = alert.last_updated = frame.timestamp
                changed.append(alert)
        return changed


ACTIVITIES = ('present','standing','walking','entering','exiting','parked')
DEFAULT_ROWS = [dict(track_id='P101',object_type='person',label='Person',zone='main_gate',activity='standing',start_seconds=30,end_seconds=300,authorized='unknown')]


def validate_custom(rows, duration):
    if not 30 <= duration <= 1800 or duration % 30:
        raise ValueError('Mission duration must be 30–1800 seconds in 30-second steps.')
    if len(rows)>30:
        raise ValueError('Use at most 30 observation intervals.')
    clean=[]
    for i,row in enumerate(rows,1):
        try:
            track=str(row['track_id']).strip().upper(); typ=row['object_type']; label=str(row['label']).strip()
            zone=row['zone']; activity=row['activity']; auth=row['authorized']
            start=float(row['start_seconds']); end=float(row['end_seconds'])
            if not re.fullmatch(r'[A-Z][A-Z0-9_-]{0,19}',track) or not label or len(label)>80 or label.lower() in ('none','nan'):
                raise ValueError('Invalid track ID or label.')
            if typ not in cfg.OBJECT_TYPES or zone not in cfg.PROPERTY_ZONES or activity not in ACTIVITIES or auth not in ('yes','no','unknown'):
                raise ValueError('Choose valid object, zone, activity and authorization.')
            if not math.isfinite(start) or not math.isfinite(end) or not 0<=start<end<=duration or start%30 or end%30:
                raise ValueError('Intervals must be within the mission, with 30-second boundaries and end > start.')
            if activity in ('entering','exiting') and zone!='main_gate':
                raise ValueError('Entry/exit activities must occur at main_gate.')
            item=dict(track_id=track,object_type=typ,label=label,zone=zone,activity=activity,start_seconds=int(start),end_seconds=int(end),authorized={'yes':True,'no':False,'unknown':None}[auth])
            for old in clean:
                if old['track_id']==track:
                    if (old['object_type'],old['label'])!=(typ,label):
                        raise ValueError('Reuse the same label and type for the same track ID.')
                    if start<old['end_seconds'] and end>old['start_seconds']:
                        raise ValueError('Intervals for one track ID cannot overlap.')
            clean.append(item)
        except (KeyError,TypeError,ValueError) as exc:
            raise ValueError(f'Observation row {i}: {exc}') from exc
    return clean


def custom_frames(rows,start,duration,battery,altitude):
    """Generate the same JSON-line input contract as the original simulator."""
    mid='MISSION-'+uuid4().hex[:8].upper()
    route=['main_gate','parking','warehouse','garage','restricted_zone']
    for index,elapsed in enumerate(range(0,duration+1,30)):
        active=[{k:v for k,v in r.items() if k not in ('start_seconds','end_seconds')} for r in rows if r['start_seconds']<=elapsed<r['end_seconds']]
        zone=active[0]['zone'] if active else route[index%len(route)]
        pos=cfg.PROPERTY_ZONES[zone]; ts=start+timedelta(seconds=elapsed)
        telemetry=Telemetry(drone_id=cfg.DRONE_ID,timestamp=ts,latitude=round(18.5204+pos['y']*.00001,7),longitude=round(73.8567+pos['x']*.00001,7),altitude=float(altitude),battery=round(max(0,battery-elapsed*.002),2),zone=zone,speed=2.5,heading=90,status='PATROLLING')
        yield VideoFrame(frame_id=f'F{index+1:04d}',mission_id=mid,timestamp=ts,description='\n'.join(json.dumps(r) for r in active) or 'No visible objects or activity.',telemetry=telemetry,source='simulation')


class PolicyPipeline(DroneIQPipeline):
    def __init__(self):
        super().__init__()
        self.security=PolicySecurityEngine()

    def set_policy(self, policy):
        self.security=PolicySecurityEngine(policy)

    def stream_custom(self, rows,start,duration,battery,altitude):
        self.reset()
        self.scenario_key='custom_mission'
        for frame in custom_frames(rows,start,duration,battery,altitude):
            yield self.process_frame(frame)

    def get_summary(self):
        result=super().get_summary()
        if result:
            result['security_policy']=asdict(self.security.policy)
        return result
