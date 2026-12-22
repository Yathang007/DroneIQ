
from uuid import uuid4

from config import (
    PROPERTY_ZONES,
    VEHICLE_TYPES,
    MAX_OBSERVATION_GAP_SECONDS
)

from models import (
    ObjectMemory,
    SecurityEvent,
    VideoFrame
)


class TemporalMemory:
    """Maintain contextual object memory across video frames."""

    def __init__(self):

        self.objects = {}
        self.events = []
        self.mission_id = None

    @staticmethod
    def zone_name(zone):

        return PROPERTY_ZONES.get(
            zone, {}
        ).get("name", zone)

    def create_event(
        self,
        frame,
        obj,
        event_type,
        description,
        duration=0,
        evidence=None
    ):

        event = SecurityEvent(
            event_id=f"EVT-{uuid4().hex[:10].upper()}",
            mission_id=frame.mission_id,
            timestamp=frame.timestamp,
            event_type=event_type,
            description=description,
            zone=obj.zone,
            track_id=obj.track_id,
            object_type=obj.object_type,
            duration_seconds=duration,
            evidence_frames=(
                list(evidence)
                if evidence is not None
                else [frame.frame_id]
            )
        )

        self.events.append(event)

        return event

    def process_frame(self, frame: VideoFrame):
        """Update object memory and generate contextual events."""

        if self.mission_id is None:
            self.mission_id = frame.mission_id

        if frame.mission_id != self.mission_id:
            raise ValueError(
                "TemporalMemory cannot mix missions."
            )

        new_events = []

        visible_ids = {
            obj.track_id
            for obj in frame.objects
        }

        for obj in frame.objects:

            track_id = obj.track_id
            zone = self.zone_name(obj.zone)

            # First observation of an object.
            if track_id not in self.objects:

                memory = ObjectMemory(
                    track_id=track_id,
                    object_type=obj.object_type,
                    label=obj.label,
                    first_seen=frame.timestamp,
                    last_seen=frame.timestamp,
                    current_zone=obj.zone,
                    zone_entered_at=frame.timestamp,
                    visited_zones=[obj.zone]
                )

                self.objects[track_id] = memory

                new_events.append(
                    self.create_event(
                        frame,
                        obj,
                        "OBJECT_DETECTED",
                        f"{obj.label} spotted at {zone}."
                    )
                )

            memory = self.objects[track_id]

            observation_gap = (
                frame.timestamp - memory.last_seen
            ).total_seconds()

            # Do not assume continuous presence
            # after an extended observation gap.
            if (
                not memory.active
                or observation_gap >
                MAX_OBSERVATION_GAP_SECONDS
            ):

                memory.zone_entered_at = frame.timestamp
                memory.dwell_seconds = 0
                memory.evidence_frames = []

            memory.active = True

            # Detect movement between property zones.
            if memory.current_zone != obj.zone:

                previous_zone = self.zone_name(
                    memory.current_zone
                )

                new_events.append(
                    self.create_event(
                        frame,
                        obj,
                        "ZONE_CHANGED",
                        f"{obj.label} moved from "
                        f"{previous_zone} to {zone}."
                    )
                )

                memory.current_zone = obj.zone
                memory.zone_entered_at = frame.timestamp
                memory.dwell_seconds = 0
                memory.evidence_frames = []

                if obj.zone not in memory.visited_zones:
                    memory.visited_zones.append(obj.zone)

            # Update temporal information.
            memory.last_seen = frame.timestamp
            memory.observation_count += 1

            if frame.frame_id not in memory.evidence_frames:
                memory.evidence_frames.append(
                    frame.frame_id
                )

            memory.dwell_seconds = (
                frame.timestamp - memory.zone_entered_at
            ).total_seconds()

            # Count an entry only when the object
            # transitions from outside to inside.
            if (
                obj.activity == "entering"
                and obj.zone == "main_gate"
                and not memory.inside_property
            ):

                memory.entry_count += 1
                memory.inside_property = True

                new_events.append(
                    self.create_event(
                        frame,
                        obj,
                        "PROPERTY_ENTRY",
                        f"{obj.label} entered the property. "
                        f"Visit number: {memory.entry_count}."
                    )
                )

            # Count an exit only once per visit.
            elif (
                obj.activity == "exiting"
                and obj.zone == "main_gate"
                and memory.inside_property
            ):

                memory.exit_count += 1
                memory.inside_property = False

                new_events.append(
                    self.create_event(
                        frame,
                        obj,
                        "PROPERTY_EXIT",
                        f"{obj.label} exited the property."
                    )
                )

        # Mark missing objects as inactive.
        # Missing visibility does not prove an exit.
        for track_id, memory in self.objects.items():

            if track_id not in visible_ids:

                memory.active = False
                memory.dwell_seconds = 0

        return new_events

    def get_object(self, track_id):

        return self.objects.get(track_id)

    def get_all_objects(self):

        return list(self.objects.values())

    def get_active_objects(self):

        return [
            obj
            for obj in self.objects.values()
            if obj.active
        ]

    def get_vehicle_entries(self):

        return sum(
            obj.entry_count
            for obj in self.objects.values()
            if obj.object_type in VEHICLE_TYPES
        )

    def get_statistics(self):

        return {
            "unique_objects": len(self.objects),

            "active_objects": len(
                self.get_active_objects()
            ),

            "unique_vehicles": sum(
                obj.object_type in VEHICLE_TYPES
                for obj in self.objects.values()
            ),

            "unique_people": sum(
                obj.object_type == "person"
                for obj in self.objects.values()
            ),

            "vehicle_entries": self.get_vehicle_entries(),

            "total_entries": sum(
                obj.entry_count
                for obj in self.objects.values()
            ),

            "total_exits": sum(
                obj.exit_count
                for obj in self.objects.values()
            ),

            "total_events": len(self.events)
        }

    def reset(self):

        self.objects.clear()
        self.events.clear()
        self.mission_id = None


def main():

    from simulator import DroneSimulator
    from perception import PerceptionEngine

    simulator = DroneSimulator()
    perception = PerceptionEngine()
    memory = TemporalMemory()

    print("=" * 65)
    print("DroneIQ - Temporal Context Engine")
    print("=" * 65)

    for frame in simulator.generate_frames(
        "repeated_vehicle"
    ):

        frame = perception.process_frame(frame)

        events = memory.process_frame(frame)

        for event in events:

            print(
                f"[{event.timestamp.strftime('%H:%M:%S')}] "
                f"{event.event_type}: "
                f"{event.description}"
            )

    print("\nContextual statistics:")

    for key, value in memory.get_statistics().items():

        print(f"  {key}: {value}")

    print("\nObject memory:")

    for obj in memory.get_all_objects():

        print(f"\nObject: {obj.label}")
        print(f"Track ID: {obj.track_id}")
        print(f"Observations: {obj.observation_count}")
        print(f"Entries: {obj.entry_count}")
        print(f"Exits: {obj.exit_count}")
        print(f"Visited zones: {obj.visited_zones}")


if __name__ == "__main__":
    main()
