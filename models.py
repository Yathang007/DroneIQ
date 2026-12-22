
from dataclasses import dataclass, field, asdict
from datetime import datetime
from typing import Optional


@dataclass
class Telemetry:
    """Drone telemetry associated with a video frame."""

    drone_id: str
    timestamp: datetime
    latitude: float
    longitude: float
    altitude: float
    battery: float
    zone: str
    speed: float = 0.0
    heading: float = 0.0
    status: str = "PATROLLING"

    def to_dict(self):
        return asdict(self)


@dataclass
class DetectedObject:
    """An object observed in a video frame."""

    track_id: str
    object_type: str
    label: str
    zone: str
    color: Optional[str] = None
    confidence: Optional[float] = None
    activity: str = "present"
    authorized: Optional[bool] = None
    bbox: Optional[tuple] = None
    source: str = "simulation"

    def to_dict(self):
        return asdict(self)


@dataclass
class VideoFrame:
    """A unified video frame and telemetry record."""

    frame_id: str
    mission_id: str
    timestamp: datetime
    description: str
    telemetry: Telemetry
    objects: list[DetectedObject] = field(
        default_factory=list
    )
    source: str = "simulation"

    def to_dict(self):
        return asdict(self)


@dataclass
class ObjectMemory:
    """Temporal memory maintained for each tracked object."""

    track_id: str
    object_type: str
    label: str
    first_seen: datetime
    last_seen: datetime
    current_zone: str

    observation_count: int = 0
    entry_count: int = 0
    exit_count: int = 0

    zone_entered_at: Optional[datetime] = None
    dwell_seconds: float = 0.0

    active: bool = True
    inside_property: bool = False

    visited_zones: list[str] = field(
        default_factory=list
    )

    evidence_frames: list[str] = field(
        default_factory=list
    )

    def to_dict(self):
        return asdict(self)


@dataclass
class SecurityEvent:
    """A meaningful activity derived from observations."""

    event_id: str
    mission_id: str
    timestamp: datetime
    event_type: str
    description: str
    zone: str

    track_id: Optional[str] = None
    object_type: Optional[str] = None
    duration_seconds: float = 0.0

    evidence_frames: list[str] = field(
        default_factory=list
    )

    def to_dict(self):
        return asdict(self)


@dataclass
class SecurityAlert:
    """An explainable security or drone safety incident."""

    alert_id: str
    mission_id: str
    timestamp: datetime
    rule_name: str
    severity: str
    risk_score: int
    title: str
    description: str
    zone: str
    recommendation: str

    track_id: Optional[str] = None
    status: str = "ACTIVE"

    last_updated: Optional[datetime] = None
    resolved_at: Optional[datetime] = None

    evidence_frames: list[str] = field(
        default_factory=list
    )

    risk_factors: list[str] = field(
        default_factory=list
    )

    def to_dict(self):
        return asdict(self)
