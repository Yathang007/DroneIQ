
from uuid import uuid4

from config import (
    PROPERTY_ZONES,
    VEHICLE_TYPES,
    RESTRICTED_START_HOUR,
    RESTRICTED_END_HOUR,
    LOITERING_THRESHOLD_SECONDS,
    REPEATED_ENTRY_THRESHOLD,
    LOW_BATTERY_THRESHOLD,
    CRITICAL_BATTERY_THRESHOLD,
    MIN_SAFE_ALTITUDE,
    TELEMETRY_TIMEOUT_SECONDS,
    RISK_WEIGHTS
)

from models import SecurityAlert


class SecurityEngine:
    """Context-aware security and drone safety reasoning."""

    def __init__(self):

        self.alerts = {}
        self.active_incidents = {}
        self.last_telemetry_time = None
        self.mission_id = None

    @staticmethod
    def is_after_hours(timestamp):

        hour = timestamp.hour

        return (
            hour >= RESTRICTED_START_HOUR
            or hour < RESTRICTED_END_HOUR
        )

    @staticmethod
    def get_severity(score):

        if score >= 80:
            return "CRITICAL"

        if score >= 60:
            return "HIGH"

        if score >= 30:
            return "MEDIUM"

        return "LOW"

    @staticmethod
    def calculate_risk(
        after_hours=False,
        restricted_zone=False,
        loitering=False,
        repeated_activity=False
    ):

        score = RISK_WEIGHTS["base"]
        factors = []

        conditions = {
            "after_hours": after_hours,
            "restricted_zone": restricted_zone,
            "loitering": loitering,
            "repeated_activity": repeated_activity
        }

        for factor, enabled in conditions.items():

            if enabled:

                weight = RISK_WEIGHTS[factor]
                score += weight

                factors.append(
                    f"{factor.replace('_', ' ').title()} "
                    f"(+{weight})"
                )

        return min(score, 100), factors

    def create_or_update_alert(
        self,
        frame,
        rule_name,
        title,
        description,
        zone,
        recommendation,
        risk_score,
        track_id=None,
        risk_factors=None,
        evidence_frames=None
    ):

        incident_key = (
            rule_name,
            track_id or frame.telemetry.drone_id
        )

        evidence = list(
            evidence_frames or [frame.frame_id]
        )

        if frame.frame_id not in evidence:
            evidence.append(frame.frame_id)

        # Update an existing incident instead of
        # generating another duplicate alert.
        if incident_key in self.active_incidents:

            alert_id = self.active_incidents[
                incident_key
            ]

            alert = self.alerts[alert_id]

            alert.last_updated = frame.timestamp
            alert.description = description

            alert.risk_score = max(
                alert.risk_score,
                risk_score
            )

            alert.severity = self.get_severity(
                alert.risk_score
            )

            alert.evidence_frames = list(
                dict.fromkeys(
                    alert.evidence_frames + evidence
                )
            )

            alert.risk_factors = list(
                dict.fromkeys(
                    alert.risk_factors
                    + (risk_factors or [])
                )
            )

            return alert

        alert = SecurityAlert(
            alert_id=f"ALT-{uuid4().hex[:10].upper()}",
            mission_id=frame.mission_id,
            timestamp=frame.timestamp,
            rule_name=rule_name,
            severity=self.get_severity(risk_score),
            risk_score=risk_score,
            title=title,
            description=description,
            zone=zone,
            recommendation=recommendation,
            track_id=track_id,
            status="ACTIVE",
            last_updated=frame.timestamp,
            evidence_frames=evidence,
            risk_factors=risk_factors or []
        )

        self.alerts[alert.alert_id] = alert

        self.active_incidents[
            incident_key
        ] = alert.alert_id

        return alert

    def evaluate_frame(self, frame, memory):
        """Evaluate security and safety conditions."""

        if self.mission_id is None:
            self.mission_id = frame.mission_id

        if frame.mission_id != self.mission_id:
            raise ValueError(
                "SecurityEngine cannot mix missions."
            )

        changed_alerts = []
        triggered_keys = set()

        after_hours = self.is_after_hours(
            frame.timestamp
        )

        def trigger(**kwargs):

            key = (
                kwargs["rule_name"],
                kwargs.get("track_id")
                or frame.telemetry.drone_id
            )

            triggered_keys.add(key)

            alert = self.create_or_update_alert(
                frame,
                **kwargs
            )

            changed_alerts.append(alert)

        # Evaluate object-related security rules.
        for obj in frame.objects:

            state = memory.get_object(obj.track_id)

            if state is None:
                continue

            restricted = PROPERTY_ZONES.get(
                obj.zone, {}
            ).get("restricted", False)

            repeated = (
                state.entry_count >=
                REPEATED_ENTRY_THRESHOLD
            )

            loitering = (
                obj.object_type == "person"
                and obj.zone == "main_gate"
                and state.dwell_seconds >=
                LOITERING_THRESHOLD_SECONDS
            )

            score, factors = self.calculate_risk(
                after_hours=after_hours,
                restricted_zone=restricted,
                loitering=loitering,
                repeated_activity=repeated
            )

            # Rule 1: Nighttime loitering.
            if loitering and after_hours:

                trigger(
                    rule_name="NIGHT_LOITERING",
                    title="Nighttime loitering detected",
                    description=(
                        f"{obj.label} observed near Main Gate "
                        f"for {state.dwell_seconds:.0f} seconds "
                        "during restricted hours."
                    ),
                    zone=obj.zone,
                    recommendation=(
                        "Request security personnel to verify "
                        "the activity and review evidence."
                    ),
                    risk_score=max(score, 60),
                    track_id=obj.track_id,
                    risk_factors=factors,
                    evidence_frames=state.evidence_frames
                )

            # Rule 2: Restricted-zone presence.
            if (
                restricted
                and obj.object_type == "person"
                and obj.authorized is not True
            ):

                trigger(
                    rule_name="RESTRICTED_ZONE",
                    title="Restricted-zone presence",
                    description=(
                        f"{obj.label} detected inside a "
                        "restricted area without confirmed "
                        "authorization."
                    ),
                    zone=obj.zone,
                    recommendation=(
                        "Verify authorization and request "
                        "a security review."
                    ),
                    risk_score=max(score, 60),
                    track_id=obj.track_id,
                    risk_factors=factors,
                    evidence_frames=state.evidence_frames
                )

            # Rule 3: After-hours vehicle entry.
            if (
                obj.object_type in VEHICLE_TYPES
                and obj.activity == "entering"
                and obj.zone == "main_gate"
                and after_hours
            ):

                trigger(
                    rule_name="AFTER_HOURS_ENTRY",
                    title="After-hours vehicle entry",
                    description=(
                        f"{obj.label} entering the property "
                        "during restricted hours."
                    ),
                    zone=obj.zone,
                    recommendation=(
                        "Verify the vehicle against the "
                        "approved access schedule."
                    ),
                    risk_score=max(score, 35),
                    track_id=obj.track_id,
                    risk_factors=factors,
                    evidence_frames=state.evidence_frames
                )

            # Rule 4: Repeated vehicle entry.
            # Repeated visits are a review signal,
            # not proof of malicious behaviour.
            if (
                obj.object_type in VEHICLE_TYPES
                and repeated
                and obj.activity == "entering"
                and obj.zone == "main_gate"
            ):

                trigger(
                    rule_name="REPEATED_ENTRY",
                    title="Repeated vehicle visit",
                    description=(
                        f"{obj.label} has entered the "
                        f"property {state.entry_count} times."
                    ),
                    zone=obj.zone,
                    recommendation=(
                        "Review the visit history if required. "
                        "Repeated visits alone do not establish "
                        "a security threat."
                    ),
                    risk_score=max(score, 20),
                    track_id=obj.track_id,
                    risk_factors=factors,
                    evidence_frames=state.evidence_frames
                )

        telemetry = frame.telemetry

        # Rule 5: Drone battery safety.
        if telemetry.battery <= LOW_BATTERY_THRESHOLD:

            critical = (
                telemetry.battery <=
                CRITICAL_BATTERY_THRESHOLD
            )

            trigger(
                rule_name="BATTERY_LOW",
                title=(
                    "Critical drone battery"
                    if critical
                    else "Low drone battery"
                ),
                description=(
                    f"Drone battery is "
                    f"{telemetry.battery:.1f}%."
                ),
                zone=telemetry.zone,
                recommendation=(
                    "Notify the operator and recommend "
                    "return-to-dock according to the "
                    "approved flight safety procedure."
                ),
                risk_score=95 if critical else 70,
                risk_factors=[
                    "Battery below configured threshold"
                ]
            )

        # Rule 6: Unsafe altitude.
        if (
            telemetry.altitude < MIN_SAFE_ALTITUDE
            and telemetry.status == "PATROLLING"
        ):

            trigger(
                rule_name="LOW_ALTITUDE",
                title="Low patrol altitude",
                description=(
                    f"Drone altitude is "
                    f"{telemetry.altitude:.1f} metres, "
                    "below the configured patrol threshold."
                ),
                zone=telemetry.zone,
                recommendation=(
                    "Request operator verification of "
                    "altitude and nearby obstacles."
                ),
                risk_score=70,
                risk_factors=[
                    "Altitude below configured threshold"
                ]
            )

        # Rule 7: Telemetry gap detection.
        if self.last_telemetry_time is not None:

            gap = (
                telemetry.timestamp
                - self.last_telemetry_time
            ).total_seconds()

            if gap > TELEMETRY_TIMEOUT_SECONDS:

                trigger(
                    rule_name="TELEMETRY_GAP",
                    title="Telemetry interruption detected",
                    description=(
                        f"A telemetry gap of {gap:.0f} "
                        "seconds was detected."
                    ),
                    zone=telemetry.zone,
                    recommendation=(
                        "Review the communication link "
                        "and verify drone status."
                    ),
                    risk_score=75,
                    risk_factors=[
                        "Telemetry interval exceeded"
                    ]
                )

        self.last_telemetry_time = telemetry.timestamp

        # Close incidents whose conditions
        # are no longer observed.
        for key in list(self.active_incidents):

            if key not in triggered_keys:

                alert_id = self.active_incidents.pop(key)

                alert = self.alerts[alert_id]

                alert.status = "CONDITION_CLEARED"
                alert.resolved_at = frame.timestamp
                alert.last_updated = frame.timestamp

                changed_alerts.append(alert)

        return changed_alerts

    def get_all_alerts(self):

        return list(self.alerts.values())

    def get_active_alerts(self):

        return [
            alert
            for alert in self.alerts.values()
            if alert.status == "ACTIVE"
        ]

    def get_statistics(self):

        alerts = self.get_all_alerts()

        return {
            "total_incidents": len(alerts),

            "active_incidents": len(
                self.get_active_alerts()
            ),

            "critical": sum(
                a.severity == "CRITICAL"
                for a in alerts
            ),

            "high": sum(
                a.severity == "HIGH"
                for a in alerts
            ),

            "medium": sum(
                a.severity == "MEDIUM"
                for a in alerts
            ),

            "low": sum(
                a.severity == "LOW"
                for a in alerts
            )
        }

    def reset(self):

        self.alerts.clear()
        self.active_incidents.clear()
        self.last_telemetry_time = None
        self.mission_id = None


def main():

    from simulator import DroneSimulator
    from perception import PerceptionEngine
    from memory import TemporalMemory

    simulator = DroneSimulator()

    print("=" * 65)
    print("DroneIQ - Security Intelligence Engine")
    print("=" * 65)

    for scenario in simulator.scenarios:

        perception = PerceptionEngine()
        memory = TemporalMemory()
        security = SecurityEngine()

        for frame in simulator.generate_frames(scenario):

            frame = perception.process_frame(frame)

            memory.process_frame(frame)

            security.evaluate_frame(frame, memory)

        print(f"\nScenario: {scenario}")

        alerts = security.get_all_alerts()

        if not alerts:

            print("  No security or safety incidents.")

        for alert in alerts:

            print(
                f"  [{alert.severity}] "
                f"{alert.title}"
            )

            print(
                f"  Risk: {alert.risk_score}/100"
            )

            print(
                f"  Status: {alert.status}"
            )

            print(
                f"  Evidence: "
                f"{len(alert.evidence_frames)} frames"
            )

        print(f"  Total incidents: {len(alerts)}")


if __name__ == "__main__":
    main()
