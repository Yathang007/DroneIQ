
from time import perf_counter

from simulator import DroneSimulator
from perception import PerceptionEngine
from memory import TemporalMemory
from security import SecurityEngine
from database import DroneDatabase


class DroneIQPipeline:
    """Orchestrate the complete DroneIQ processing workflow."""

    def __init__(self, db_path=":memory:"):

        self.simulator = DroneSimulator()
        self.database = DroneDatabase(db_path)

        self.perception = PerceptionEngine()
        self.memory = TemporalMemory()
        self.security = SecurityEngine()

        self.mission_id = None
        self.scenario_key = None
        self.latest_frame = None

        self.processed_frames = 0
        self.processing_time = 0.0

    def reset(self):

        self.perception.reset()
        self.memory.reset()
        self.security.reset()

        self.mission_id = None
        self.latest_frame = None

        self.processed_frames = 0
        self.processing_time = 0.0

    def process_frame(self, frame):
        """Process one incoming frame."""

        started = perf_counter()

        if self.mission_id is None:
            self.mission_id = frame.mission_id

        if frame.mission_id != self.mission_id:
            raise ValueError("Unexpected mission ID.")

        # Stage 1: Perception
        frame = self.perception.process_frame(frame)

        # Stage 2: Index the incoming frame
        self.database.save_frame(frame)

        # Stage 3: Temporal reasoning
        events = self.memory.process_frame(frame)

        # Stage 4: Security reasoning
        alerts = self.security.evaluate_frame(
            frame, self.memory
        )

        # Stage 5: Persist derived intelligence
        for event in events:
            self.database.save_event(event)

        for alert in alerts:
            self.database.save_alert(alert)

        self.latest_frame = frame
        self.processed_frames += 1

        elapsed = perf_counter() - started
        self.processing_time += elapsed

        return {
            "frame": frame,
            "events": events,
            "alerts": alerts,
            "processing_ms": elapsed * 1000
        }

    def stream_mission(
        self,
        scenario_key="normal_patrol",
        battery_override=None,
        altitude_override=None
    ):
        """Yield processed frames individually."""

        self.reset()
        self.scenario_key = scenario_key

        frames = self.simulator.generate_frames(
            scenario_key,
            battery_override=battery_override,
            altitude_override=altitude_override
        )

        for frame in frames:
            yield self.process_frame(frame)

    def run_mission(
        self,
        scenario_key="normal_patrol",
        battery_override=None,
        altitude_override=None
    ):
        """Execute an entire simulated mission."""

        for result in self.stream_mission(
            scenario_key,
            battery_override,
            altitude_override
        ):
            pass

        return self.get_summary()

    def get_summary(self):
        """Return aggregated mission intelligence."""

        if self.mission_id is None:
            return {}

        database_stats = (
            self.database.get_mission_statistics(
                self.mission_id
            )
        )

        return {
            "mission_id": self.mission_id,
            "scenario": self.scenario_key,

            "database": database_stats,

            "perception": (
                self.perception.get_statistics()
            ),

            "memory": (
                self.memory.get_statistics()
            ),

            "security": (
                self.security.get_statistics()
            ),

            "performance": {
                "processed_frames": self.processed_frames,

                "processing_seconds": round(
                    self.processing_time, 6
                ),

                "average_frame_ms": round(
                    self.processing_time
                    / max(self.processed_frames, 1)
                    * 1000,
                    3
                ),

                "frames_per_second": round(
                    self.processed_frames
                    / max(self.processing_time, 0.000001),
                    2
                )
            }
        }

    def close(self):

        self.database.close()


def main():

    pipeline = DroneIQPipeline()

    print("=" * 65)
    print("DroneIQ - Integrated Processing Pipeline")
    print("=" * 65)

    try:

        for scenario in pipeline.simulator.scenarios:

            result = pipeline.run_mission(scenario)

            print(f"\nScenario: {scenario}")
            print(f"Mission: {result['mission_id']}")

            print(
                "Frames:",
                result["database"]["frames"]
            )

            print(
                "Unique objects:",
                result["memory"]["unique_objects"]
            )

            print(
                "Vehicle entries:",
                result["memory"]["vehicle_entries"]
            )

            print(
                "Events:",
                result["database"]["events"]
            )

            print(
                "Incidents:",
                result["security"]["total_incidents"]
            )

            print(
                "Average processing time:",
                result["performance"]["average_frame_ms"],
                "ms/frame"
            )

        print("\nAll missions processed successfully.")

    finally:

        pipeline.close()


if __name__ == "__main__":
    main()
