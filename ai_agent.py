
import re

from agent_tools import AgentTools


class DroneIQAgent:
    """
    Offline conversational security analyst.

    Uses deterministic intent recognition,
    controlled tools and evidence-grounded answers.
    """

    def __init__(self, pipeline):

        self.tools = AgentTools(pipeline)
        self.history = []
        self.last_object_type = None
        self.tool_trace = []

    def call_tool(self, name, **arguments):

        result = self.tools.execute(
            name, arguments
        )

        self.tool_trace.append({
            "tool": name,
            "arguments": arguments
        })

        return result

    @staticmethod
    def detect_object_type(question):

        aliases = {
            "truck": ["truck", "ford", "f150", "pickup"],
            "person": ["person", "people", "pedestrian"],
            "car": ["car", "cars"],
            "motorcycle": ["motorcycle", "motorbike"],
            "bus": ["bus", "buses"],
            "bicycle": ["bicycle", "cyclist"]
        }

        for object_type, words in aliases.items():

            for word in words:

                if re.search(
                    r"\b" + re.escape(word) + r"s?\b",
                    question
                ):
                    return object_type

        return None

    @staticmethod
    def format_time(timestamp):

        return timestamp.replace("T", " ")

    @staticmethod
    def format_zone(zone):

        return zone.replace("_", " ").title()

    def summarize(self):

        summary = self.call_tool("mission_summary")

        frames = summary["database"]["frames"]
        objects = summary["memory"]["unique_objects"]
        entries = summary["memory"]["vehicle_entries"]
        incidents = summary["security"]["total_incidents"]
        active = summary["security"]["active_incidents"]

        return (
            f"DroneIQ analysed {frames} simulated frames, "
            f"identified {objects} unique tracked objects, "
            f"recorded {entries} vehicle entries and "
            f"generated {incidents} security or safety "
            f"incidents, with {active} conditions "
            "remaining active."
        )

    def answer_objects(self, object_type=None):

        objects = self.call_tool(
            "list_objects",
            object_type=object_type
        )

        if not objects:
            return "No matching objects were observed."

        lines = [
            f"Identified {len(objects)} unique tracked object(s):"
        ]

        for obj in objects:

            zones = ", ".join(
                self.format_zone(zone)
                for zone in obj.get("visited_zones", [])
            )

            lines.append(
                f"- **{obj['label']}** ({obj['track_id']}): "
                f"{obj['observation_count']} observations; "
                f"zones: {zones}."
            )

        return "\n".join(lines)

    def answer_entries(self, object_type=None):

        objects = self.call_tool(
            "list_objects",
            object_type=object_type
        )

        events = self.call_tool(
            "list_events",
            event_type="PROPERTY_ENTRY"
        )

        allowed_ids = {
            obj["track_id"] for obj in objects
        }

        events = [
            event for event in events
            if event["track_id"] in allowed_ids
        ]

        if not events:

            return (
                "No matching property-entry events "
                "were recorded."
            )

        lines = [
            f"Recorded **{len(events)} entry event(s)**."
        ]

        for event in events:

            evidence = ", ".join(
                event["evidence_frames"]
            )

            lines.append(
                f"- {self.format_time(event['timestamp'])}: "
                f"{event['description']} "
                f"Evidence: {evidence}."
            )

        return "\n".join(lines)

    def answer_alerts(
        self,
        active_only=False,
        object_type=None,
        rule_name=None
    ):

        alerts = self.call_tool(
            "list_alerts",
            status="ACTIVE" if active_only else None
        )

        if object_type:

            objects = self.call_tool(
                "list_objects",
                object_type=object_type
            )

            allowed_ids = {
                obj["track_id"] for obj in objects
            }

            alerts = [
                alert for alert in alerts
                if alert["track_id"] in allowed_ids
            ]

        if rule_name:

            alerts = [
                alert for alert in alerts
                if alert["rule_name"] == rule_name
            ]

        if not alerts:
            return "No matching incidents were recorded."

        lines = [
            f"Found **{len(alerts)} incident(s)**."
        ]

        for alert in alerts:

            evidence = ", ".join(
                alert["evidence_frames"]
            )

            factors = ", ".join(
                alert["risk_factors"]
            )

            lines.append(
                f"\n**{alert['severity']} — "
                f"{alert['title']}**\n"
                f"- Triggered: "
                f"{self.format_time(alert['timestamp'])}\n"
                f"- Reason: {alert['description']}\n"
                f"- Risk: {alert['risk_score']}/100\n"
                f"- Factors: {factors}\n"
                f"- Status: {alert['status']}\n"
                f"- Recommendation: "
                f"{alert['recommendation']}\n"
                f"- Evidence: {evidence}"
            )

        return "\n".join(lines)

    def answer_frames(self, object_type=None):

        frames = self.call_tool(
            "search_frames",
            object_type=object_type,
            limit=100
        )

        if not frames:
            return "No matching frames were found."

        lines = [
            f"Retrieved **{len(frames)} matching frames**."
        ]

        for frame in frames[:15]:

            lines.append(
                f"- {frame['frame_id']} — "
                f"{self.format_time(frame['timestamp'])}"
            )

        if len(frames) > 15:

            lines.append(
                "Showing the first 15 results. "
                "Use the frame index for more."
            )

        return "\n".join(lines)

    def answer_history(self, track_id):

        history = self.call_tool(
            "object_history",
            track_id=track_id
        )

        if not history:
            return "No matching object history was found."

        lines = [
            f"History for **{history[0]['label']}** "
            f"({track_id}):"
        ]

        for observation in history:

            lines.append(
                f"- {observation['timestamp']} | "
                f"{self.format_zone(observation['zone'])} | "
                f"{observation['activity']} | "
                f"{observation['frame_id']}"
            )

        return "\n".join(lines)

    def ask(self, question):

        question = question.strip()

        if not question:
            return "Please enter a question."

        self.tool_trace = []

        q = question.lower()

        object_type = self.detect_object_type(q)

        if object_type:
            self.last_object_type = object_type

        elif re.search(
            r"\b(it|its|they|their|them|that vehicle)\b", q
        ):
            object_type = self.last_object_type

        track_match = re.search(
            r"\b[vp]\d{3}\b", q
        )

        if any(
            word in q for word in
            ["summary", "summarize", "summarise", "overview"]
        ):

            answer = self.summarize()

        elif track_match:

            answer = self.answer_history(
                track_match.group().upper()
            )

        elif "loiter" in q:

            answer = self.answer_alerts(
                rule_name="NIGHT_LOITERING"
            )

        elif any(
            word in q for word in
            [
                "alert", "risk", "incident", "danger",
                "recommend", "security", "battery",
                "altitude", "intrusion", "emergency"
            ]
        ):

            rule_name = None

            if "battery" in q:
                rule_name = "BATTERY_LOW"

            elif "altitude" in q:
                rule_name = "LOW_ALTITUDE"

            elif "intrusion" in q:
                rule_name = "RESTRICTED_ZONE"

            answer = self.answer_alerts(
                active_only="active" in q,
                object_type=object_type,
                rule_name=rule_name
            )

        elif any(
            word in q for word in
            ["enter", "entry", "entries", "visit"]
        ):

            answer = self.answer_entries(object_type)

        elif any(
            word in q for word in
            ["frame", "footage", "evidence"]
        ):

            answer = self.answer_frames(object_type)

        elif object_type or any(
            word in q for word in
            ["objects", "detected", "seen", "vehicles"]
        ):

            answer = self.answer_objects(object_type)

        else:

            answer = (
                "I could not confidently identify the "
                "requested information. Try asking about "
                "mission summaries, detected objects, "
                "vehicle entries, indexed frames, "
                "security alerts or a specific track ID."
            )

        self.history.append({
            "question": question,
            "answer": answer,
            "tools": list(self.tool_trace)
        })

        return answer


def main():

    from pipeline import DroneIQPipeline

    pipeline = DroneIQPipeline()

    try:

        pipeline.run_mission("repeated_vehicle")

        agent = DroneIQAgent(pipeline)

        questions = [
            "Summarize the mission",
            "What objects were detected?",
            "How many times did the truck enter?",
            "Show its frames",
            "What security alerts were generated?",
            "Show history of V002"
        ]

        for question in questions:

            print("\n" + "=" * 65)

            print("Question:", question)

            print("\nAnswer:")

            print(agent.ask(question))

            print("\nTools used:")

            print(agent.tool_trace)

    finally:

        pipeline.close()


if __name__ == "__main__":
    main()
