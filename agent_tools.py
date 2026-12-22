
import json


class AgentTools:
    """Controlled tools for evidence-grounded reasoning."""

    def __init__(self, pipeline):

        self.pipeline = pipeline
        self.database = pipeline.database

        self.tools = {
            "mission_summary": self.mission_summary,
            "list_objects": self.list_objects,
            "search_frames": self.search_frames,
            "object_history": self.object_history,
            "list_events": self.list_events,
            "list_alerts": self.list_alerts
        }

    @property
    def mission_id(self):

        if self.pipeline.mission_id is None:
            raise ValueError("Run a mission first.")

        return self.pipeline.mission_id

    def mission_summary(self):

        return self.pipeline.get_summary()

    def list_objects(self, object_type=None):

        objects = self.database.get_unique_objects(
            self.mission_id
        )

        if object_type:
            objects = [
                obj for obj in objects
                if obj["object_type"] == object_type
            ]

        for obj in objects:

            memory = self.pipeline.memory.get_object(
                obj["track_id"]
            )

            if memory:

                obj["entry_count"] = memory.entry_count
                obj["exit_count"] = memory.exit_count
                obj["visited_zones"] = memory.visited_zones

        return objects

    def search_frames(
        self,
        object_type=None,
        start_time=None,
        end_time=None,
        zone=None,
        track_id=None,
        limit=100
    ):

        return self.database.search_frames(
            mission_id=self.mission_id,
            object_type=object_type,
            start_time=start_time,
            end_time=end_time,
            zone=zone,
            track_id=track_id,
            limit=limit
        )

    def object_history(self, track_id):

        return self.database.get_object_history(
            self.mission_id,
            track_id
        )

    def list_events(self, event_type=None):

        events = self.database.get_events(
            self.mission_id,
            event_type=event_type
        )

        for event in events:

            event["evidence_frames"] = json.loads(
                event["evidence_frames"] or "[]"
            )

        return events

    def list_alerts(
        self,
        severity=None,
        status=None
    ):

        alerts = self.database.get_alerts(
            self.mission_id,
            severity=severity,
            status=status
        )

        for alert in alerts:

            for key in (
                "evidence_frames",
                "risk_factors"
            ):

                alert[key] = json.loads(
                    alert[key] or "[]"
                )

        return alerts

    def execute(self, tool_name, arguments=None):
        """Execute only explicitly permitted tools."""

        if tool_name not in self.tools:
            raise ValueError(
                f"Unknown tool: {tool_name}"
            )

        arguments = arguments or {}

        return self.tools[tool_name](**arguments)


def main():

    from pipeline import DroneIQPipeline

    pipeline = DroneIQPipeline()

    try:

        pipeline.run_mission("repeated_vehicle")

        tools = AgentTools(pipeline)

        print("Unique objects:")

        print(json.dumps(
            tools.execute("list_objects"),
            indent=2,
            default=str
        ))

        print("\nProperty entries:")

        print(json.dumps(
            tools.execute(
                "list_events",
                {"event_type": "PROPERTY_ENTRY"}
            ),
            indent=2,
            default=str
        ))

        print("\nAvailable tools:")

        print(list(tools.tools.keys()))

    finally:

        pipeline.close()


if __name__ == "__main__":
    main()
