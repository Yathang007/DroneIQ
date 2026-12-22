
import json
from datetime import datetime, timedelta
from uuid import uuid4

from config import (
    SCENARIO_PATH,
    PROPERTY_ZONES,
    DRONE_ID,
    DEFAULT_ALTITUDE,
    DEFAULT_BATTERY,
    FRAME_INTERVAL_SECONDS
)

from models import Telemetry, VideoFrame


class DroneSimulator:
    """Generate deterministic drone observations and telemetry."""

    def __init__(self):
        self.scenarios = self.load_scenarios()

    @staticmethod
    def load_scenarios():
        """Load security scenarios from the JSON dataset."""

        with open(SCENARIO_PATH, "r", encoding="utf-8") as file:
            return json.load(file)

    def get_available_scenarios(self):
        """Return the available scenario names."""

        return {
            key: value["name"]
            for key, value in self.scenarios.items()
        }

    @staticmethod
    def generate_coordinates(zone):
        """Generate synthetic coordinates for a property zone."""

        zone_data = PROPERTY_ZONES[zone]

        latitude = 18.5204 + zone_data["y"] * 0.00001
        longitude = 73.8567 + zone_data["x"] * 0.00001

        return round(latitude, 7), round(longitude, 7)

    @staticmethod
    def generate_description(active_objects):
        """Generate structured simulated video descriptions."""

        if not active_objects:
            return "No visible objects or activity."

        descriptions = []

        for obj in active_objects:

            observation = {
                "track_id": obj["track_id"],
                "object_type": obj["object_type"],
                "label": obj["label"],
                "zone": obj["zone"],
                "color": obj.get("color"),
                "activity": obj.get("activity", "present"),
                "authorized": obj.get("authorized")
            }

            descriptions.append(
                json.dumps(observation, ensure_ascii=False)
            )

        return "\n".join(descriptions)

    def generate_frames(
        self,
        scenario_key="normal_patrol",
        battery_override=None,
        altitude_override=None
    ):
        """Generate timestamped video frames and telemetry."""

        if scenario_key not in self.scenarios:
            raise ValueError(
                f"Unknown scenario: {scenario_key}"
            )

        scenario = self.scenarios[scenario_key]

        mission_id = f"MISSION-{uuid4().hex[:8].upper()}"

        start_time = datetime.fromisoformat(
            scenario["start_time"]
        )

        duration = scenario["duration_seconds"]

        initial_battery = (
            battery_override
            if battery_override is not None
            else scenario.get("battery", DEFAULT_BATTERY)
        )

        altitude = (
            altitude_override
            if altitude_override is not None
            else scenario.get("altitude", DEFAULT_ALTITUDE)
        )

        if not 0 <= initial_battery <= 100:
            raise ValueError("Battery must be between 0 and 100.")

        if altitude < 0:
            raise ValueError("Altitude cannot be negative.")

        patrol_route = [
            "main_gate",
            "parking",
            "warehouse",
            "garage",
            "restricted_zone"
        ]

        for frame_number, elapsed in enumerate(
            range(0, duration + 1, FRAME_INTERVAL_SECONDS),
            start=1
        ):

            timestamp = start_time + timedelta(
                seconds=elapsed
            )

            active_objects = [
                obj for obj in scenario["objects"]
                if obj["start"] <= elapsed < obj["end"]
            ]

            # Focus the simulated camera on observed activity.
            if active_objects:
                zone = active_objects[0]["zone"]
            else:
                zone = patrol_route[
                    (frame_number - 1) % len(patrol_route)
                ]

            latitude, longitude = (
                self.generate_coordinates(zone)
            )

            # Simulate gradual battery consumption.
            battery = max(
                0,
                initial_battery - elapsed * 0.002
            )

            telemetry = Telemetry(
                drone_id=DRONE_ID,
                timestamp=timestamp,
                latitude=latitude,
                longitude=longitude,
                altitude=altitude,
                battery=round(battery, 2),
                zone=zone,
                speed=2.5,
                heading=90.0,
                status="PATROLLING"
            )

            description = self.generate_description(
                active_objects
            )

            frame = VideoFrame(
                frame_id=f"F{frame_number:04d}",
                mission_id=mission_id,
                timestamp=timestamp,
                description=description,
                telemetry=telemetry,
                source="simulation"
            )

            yield frame


def main():
    """Run a standalone simulator demonstration."""

    simulator = DroneSimulator()

    print("=" * 65)
    print("DroneIQ - Drone Security Simulator")
    print("=" * 65)

    print("\nAvailable scenarios:")

    for key, name in (
        simulator.get_available_scenarios().items()
    ):
        print(f"  {key}: {name}")

    print("\nRunning: Normal Daytime Patrol\n")

    frames = list(
        simulator.generate_frames("normal_patrol")
    )

    for frame in frames[:5]:

        print(f"Frame ID: {frame.frame_id}")
        print(f"Time: {frame.timestamp}")
        print(f"Zone: {frame.telemetry.zone}")
        print(f"Altitude: {frame.telemetry.altitude} m")
        print(f"Battery: {frame.telemetry.battery}%")
        print(f"Observation: {frame.description}")
        print("-" * 65)

    print(f"\nTotal generated frames: {len(frames)}")
    print("Simulation completed successfully.")


if __name__ == "__main__":
    main()
