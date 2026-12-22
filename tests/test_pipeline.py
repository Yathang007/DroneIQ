
import pytest

from pipeline import DroneIQPipeline
from ai_agent import DroneIQAgent


@pytest.fixture
def pipeline():

    instance = DroneIQPipeline()

    yield instance

    instance.close()


@pytest.mark.parametrize(
    "scenario,frames,incidents",
    [
        ("normal_patrol", 21, 0),
        ("midnight_loitering", 15, 1),
        ("repeated_vehicle", 31, 1),
        ("restricted_intrusion", 13, 1),
        ("emergency", 15, 4)
    ]
)
def test_complete_mission(
    pipeline,
    scenario,
    frames,
    incidents
):

    result = pipeline.run_mission(scenario)

    assert result["database"]["frames"] == frames

    assert (
        result["database"]["alerts"] == incidents
    )

    assert (
        result["security"]["total_incidents"]
        == incidents
    )


def test_events_persisted(pipeline):

    pipeline.run_mission("repeated_vehicle")

    events = pipeline.database.get_events(
        pipeline.mission_id,
        event_type="PROPERTY_ENTRY"
    )

    assert len(events) == 2


def test_mission_summary(pipeline):

    pipeline.run_mission("emergency")

    agent = DroneIQAgent(pipeline)

    answer = agent.ask("Summarize the mission")

    assert "15 simulated frames" in answer
    assert "4 security or safety" in answer


def test_agent_vehicle_entries(pipeline):

    pipeline.run_mission("repeated_vehicle")

    agent = DroneIQAgent(pipeline)

    answer = agent.ask(
        "How many times did the truck enter?"
    )

    assert "2 entry event" in answer

    assert "F0001" in answer
    assert "F0021" in answer


def test_agent_follow_up(pipeline):

    pipeline.run_mission("normal_patrol")

    agent = DroneIQAgent(pipeline)

    agent.ask("What trucks were detected?")

    answer = agent.ask("Show its frames")

    assert "10 matching frames" in answer


def test_agent_alert_reasoning(pipeline):

    pipeline.run_mission("midnight_loitering")

    agent = DroneIQAgent(pipeline)

    answer = agent.ask(
        "Why was the loitering alert generated?"
    )

    assert "Nighttime loitering" in answer
    assert "Evidence" in answer


def test_agent_unknown_question(pipeline):

    pipeline.run_mission("normal_patrol")

    agent = DroneIQAgent(pipeline)

    answer = agent.ask(
        "What is the capital of France?"
    )

    assert "could not confidently" in answer


def test_mission_reset(pipeline):

    first = pipeline.run_mission("emergency")

    second = pipeline.run_mission("normal_patrol")

    assert first["mission_id"] != second["mission_id"]

    assert second["security"]["total_incidents"] == 0
    assert second["memory"]["unique_objects"] == 2
