
import json

from config import OBJECT_TYPES, PROPERTY_ZONES
from models import DetectedObject, VideoFrame


class PerceptionEngine:
    """
    Converts simulated video descriptions into
    structured object observations.

    Real video detection can later use the same
    DetectedObject data model.
    """

    def __init__(self):
        self.processed_frames = 0
        self.detected_objects = 0
        self.parsing_errors = 0

    def parse_description(self, description):
        """Extract objects from structured frame descriptions."""

        objects = []

        if not description or description.startswith(
            "No visible objects"
        ):
            return objects

        for line in description.splitlines():

            line = line.strip()

            if not line:
                continue

            try:
                data = json.loads(line)

                if not isinstance(data, dict):
                    raise ValueError("Invalid observation format")

                object_type = data.get(
                    "object_type", "unknown"
                ).lower()

                if object_type not in OBJECT_TYPES:
                    object_type = "unknown"

                zone = data.get("zone", "unknown")

                if zone not in PROPERTY_ZONES:
                    zone = "unknown"

                detected_object = DetectedObject(
                    track_id=str(data["track_id"]),
                    object_type=object_type,
                    label=data.get("label", object_type),
                    zone=zone,
                    color=data.get("color"),
                    confidence=None,
                    activity=data.get("activity", "present"),
                    authorized=data.get("authorized"),
                    source="simulation"
                )

                objects.append(detected_object)

            except (
                json.JSONDecodeError,
                KeyError,
                TypeError,
                ValueError,
                AttributeError
            ):
                self.parsing_errors += 1

        return objects

    def process_frame(self, frame: VideoFrame):
        """Process a frame and attach detected objects."""

        if frame.source == "simulation":

            frame.objects = self.parse_description(
                frame.description
            )

        self.processed_frames += 1
        self.detected_objects += len(frame.objects)

        return frame

    @staticmethod
    def describe_frame(frame: VideoFrame):
        """Generate a readable description of a processed frame."""

        if not frame.objects:
            return "No visible objects detected."

        descriptions = []

        for obj in frame.objects:

            zone_name = PROPERTY_ZONES.get(
                obj.zone, {}
            ).get("name", obj.zone)

            descriptions.append(
                f"{obj.label} {obj.activity} "
                f"at {zone_name}"
            )

        return "; ".join(descriptions) + "."

    def get_statistics(self):
        """Return perception processing statistics."""

        return {
            "processed_frames": self.processed_frames,
            "object_observations": self.detected_objects,
            "parsing_errors": self.parsing_errors
        }

    def reset(self):
        """Reset perception statistics."""

        self.processed_frames = 0
        self.detected_objects = 0
        self.parsing_errors = 0


def main():

    from simulator import DroneSimulator

    simulator = DroneSimulator()
    perception = PerceptionEngine()

    print("=" * 65)
    print("DroneIQ - Perception Engine")
    print("=" * 65)

    for frame in simulator.generate_frames(
        "normal_patrol"
    ):

        frame = perception.process_frame(frame)

        print(
            f"\n[{frame.timestamp.strftime('%H:%M:%S')}] "
            f"{frame.frame_id}"
        )

        print(perception.describe_frame(frame))

        for obj in frame.objects:

            print(
                f"  ID: {obj.track_id} | "
                f"Type: {obj.object_type} | "
                f"Activity: {obj.activity}"
            )

    print("\nPerception statistics:")

    for key, value in (
        perception.get_statistics().items()
    ):
        print(f"{key}: {value}")


if __name__ == "__main__":
    main()
