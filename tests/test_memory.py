
from simulator import DroneSimulator
from perception import PerceptionEngine
from memory import TemporalMemory


def run_scenario(scenario):

    simulator = DroneSimulator()
    perception = PerceptionEngine()
    memory = TemporalMemory()

    for frame in simulator.generate_frames(scenario):

        frame = perception.process_frame(frame)

        memory.process_frame(frame)

    return memory


def test_unique_vehicle_count():

    memory = run_scenario("repeated_vehicle")

    assert memory.get_statistics()[
        "unique_vehicles"
    ] == 1


def test_repeated_vehicle_entries():

    memory = run_scenario("repeated_vehicle")

    truck = memory.get_object("V002")

    assert truck.entry_count == 2


def test_vehicle_exit_count():

    memory = run_scenario("repeated_vehicle")

    truck = memory.get_object("V002")

    assert truck.exit_count == 1


def test_entry_event_deduplication():

    memory = run_scenario("repeated_vehicle")

    entries = [
        event
        for event in memory.events
        if event.event_type == "PROPERTY_ENTRY"
    ]

    assert len(entries) == 2


def test_zone_history():

    memory = run_scenario("repeated_vehicle")

    truck = memory.get_object("V002")

    assert truck.visited_zones == [
        "main_gate",
        "garage",
        "parking"
    ]


def test_normal_patrol_objects():

    memory = run_scenario("normal_patrol")

    assert len(memory.get_all_objects()) == 2


def test_loitering_duration():

    simulator = DroneSimulator()
    perception = PerceptionEngine()
    memory = TemporalMemory()

    max_duration = 0

    for frame in simulator.generate_frames(
        "midnight_loitering"
    ):

        frame = perception.process_frame(frame)

        memory.process_frame(frame)

        person = memory.get_object("P002")

        if person:

            max_duration = max(
                max_duration,
                person.dwell_seconds
            )

    assert max_duration == 300


def test_missing_object_not_counted_as_exit():

    memory = run_scenario("normal_patrol")

    truck = memory.get_object("V001")

    assert truck.exit_count == 0


def test_memory_reset():

    memory = run_scenario("normal_patrol")

    memory.reset()

    assert len(memory.get_all_objects()) == 0
    assert len(memory.events) == 0
    assert memory.mission_id is None
