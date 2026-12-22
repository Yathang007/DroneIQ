
from datetime import datetime

from simulator import DroneSimulator
from perception import PerceptionEngine
from memory import TemporalMemory
from security import SecurityEngine


def run_scenario(
    scenario,
    battery=None,
    altitude=None
):

    simulator = DroneSimulator()
    perception = PerceptionEngine()
    memory = TemporalMemory()
    security = SecurityEngine()

    for frame in simulator.generate_frames(
        scenario,
        battery_override=battery,
        altitude_override=altitude
    ):

        frame = perception.process_frame(frame)

        memory.process_frame(frame)

        security.evaluate_frame(frame, memory)

    return security


def test_normal_patrol_no_alerts():

    security = run_scenario("normal_patrol")

    assert len(security.get_all_alerts()) == 0


def test_midnight_loitering_alert():

    security = run_scenario("midnight_loitering")

    alerts = security.get_all_alerts()

    assert len(alerts) == 1

    assert alerts[0].rule_name == "NIGHT_LOITERING"


def test_loitering_threshold():

    security = run_scenario("midnight_loitering")

    alert = security.get_all_alerts()[0]

    assert alert.timestamp == datetime(
        2026, 12, 22, 0, 3, 30
    )


def test_alert_deduplication():

    security = run_scenario("midnight_loitering")

    alerts = [
        alert
        for alert in security.get_all_alerts()
        if alert.rule_name == "NIGHT_LOITERING"
    ]

    assert len(alerts) == 1
    assert len(alerts[0].evidence_frames) > 1


def test_restricted_zone_alert():

    security = run_scenario("restricted_intrusion")

    alerts = security.get_all_alerts()

    assert len(alerts) == 1
    assert alerts[0].rule_name == "RESTRICTED_ZONE"


def test_repeated_vehicle_alert():

    security = run_scenario("repeated_vehicle")

    alerts = security.get_all_alerts()

    assert len(alerts) == 1
    assert alerts[0].rule_name == "REPEATED_ENTRY"


def test_emergency_multiple_alerts():

    security = run_scenario("emergency")

    rules = {
        alert.rule_name
        for alert in security.get_all_alerts()
    }

    assert rules == {
        "NIGHT_LOITERING",
        "RESTRICTED_ZONE",
        "BATTERY_LOW",
        "LOW_ALTITUDE"
    }


def test_low_battery_alert():

    security = run_scenario(
        "normal_patrol",
        battery=18
    )

    alerts = security.get_all_alerts()

    assert len(alerts) == 1
    assert alerts[0].rule_name == "BATTERY_LOW"
    assert alerts[0].severity == "HIGH"


def test_critical_battery_alert():

    security = run_scenario(
        "normal_patrol",
        battery=8
    )

    alert = security.get_all_alerts()[0]

    assert alert.severity == "CRITICAL"


def test_low_altitude_alert():

    security = run_scenario(
        "normal_patrol",
        altitude=5
    )

    alerts = security.get_all_alerts()

    assert len(alerts) == 1
    assert alerts[0].rule_name == "LOW_ALTITUDE"


def test_incident_condition_cleared():

    security = run_scenario("midnight_loitering")

    alert = security.get_all_alerts()[0]

    assert alert.status == "CONDITION_CLEARED"
    assert alert.resolved_at is not None


def test_alert_evidence():

    security = run_scenario("restricted_intrusion")

    alert = security.get_all_alerts()[0]

    assert len(alert.evidence_frames) > 0
    assert alert.recommendation
    assert alert.risk_factors


def test_restricted_hours():

    assert SecurityEngine.is_after_hours(
        datetime(2026, 12, 21, 23, 0)
    )

    assert SecurityEngine.is_after_hours(
        datetime(2026, 12, 22, 2, 0)
    )

    assert not SecurityEngine.is_after_hours(
        datetime(2026, 12, 21, 12, 0)
    )


def test_risk_scoring():

    score, factors = SecurityEngine.calculate_risk(
        after_hours=True,
        loitering=True
    )

    assert score == 60
    assert len(factors) == 2


def test_telemetry_gap():

    simulator = DroneSimulator()
    perception = PerceptionEngine()
    memory = TemporalMemory()
    security = SecurityEngine()

    frames = list(
        simulator.generate_frames("normal_patrol")
    )

    for frame in [frames[0], frames[5]]:

        frame = perception.process_frame(frame)

        memory.process_frame(frame)

        security.evaluate_frame(frame, memory)

    assert any(
        alert.rule_name == "TELEMETRY_GAP"
        for alert in security.get_all_alerts()
    )
