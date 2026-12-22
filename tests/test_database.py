
import pytest

from simulator import DroneSimulator
from perception import PerceptionEngine
from database import DroneDatabase


@pytest.fixture
def mission_database():

    database = DroneDatabase(":memory:")

    simulator = DroneSimulator()
    perception = PerceptionEngine()

    mission_id = None

    for frame in simulator.generate_frames(
        "normal_patrol"
    ):

        frame = perception.process_frame(frame)

        database.save_frame(frame)

        mission_id = frame.mission_id

    yield database, mission_id

    database.close()


def test_frame_count(mission_database):

    database, mission_id = mission_database

    statistics = database.get_mission_statistics(
        mission_id
    )

    assert statistics["frames"] == 21


def test_truck_logged_correctly(mission_database):

    database, mission_id = mission_database

    trucks = database.get_observations(
        mission_id,
        object_type="truck"
    )

    assert len(trucks) == 10

    assert all(
        truck["label"] == "Blue Ford F150"
        for truck in trucks
    )


def test_unique_object_count(mission_database):

    database, mission_id = mission_database

    objects = database.get_unique_objects(
        mission_id
    )

    assert len(objects) == 2


def test_search_by_object(mission_database):

    database, mission_id = mission_database

    results = database.search_frames(
        mission_id,
        object_type="truck"
    )

    assert len(results) == 10


def test_search_by_time(mission_database):

    database, mission_id = mission_database

    results = database.search_frames(
        mission_id,
        start_time="2026-12-21T12:00:00",
        end_time="2026-12-21T12:01:00"
    )

    assert len(results) == 3


def test_search_by_zone(mission_database):

    database, mission_id = mission_database

    results = database.search_frames(
        mission_id,
        zone="garage"
    )

    assert len(results) == 8


def test_object_history(mission_database):

    database, mission_id = mission_database

    history = database.get_object_history(
        mission_id,
        "V001"
    )

    assert len(history) == 10

    assert history[0]["zone"] == "main_gate"
    assert history[-1]["zone"] == "garage"


def test_telemetry_storage(mission_database):

    database, mission_id = mission_database

    telemetry = database.get_telemetry(
        mission_id
    )

    assert len(telemetry) == 21
    assert telemetry[0]["altitude"] == 35
    assert telemetry[0]["battery"] == 95


def test_mission_isolation(mission_database):

    database, mission_id = mission_database

    simulator = DroneSimulator()
    perception = PerceptionEngine()

    second_mission_id = None

    for frame in simulator.generate_frames(
        "midnight_loitering"
    ):

        frame = perception.process_frame(frame)

        database.save_frame(frame)

        second_mission_id = frame.mission_id

    first_stats = database.get_mission_statistics(
        mission_id
    )

    second_stats = database.get_mission_statistics(
        second_mission_id
    )

    assert mission_id != second_mission_id

    assert first_stats["frames"] == 21
    assert second_stats["frames"] == 15


def test_duplicate_frame_prevention():

    database = DroneDatabase(":memory:")

    simulator = DroneSimulator()
    perception = PerceptionEngine()

    frame = next(
        simulator.generate_frames("normal_patrol")
    )

    frame = perception.process_frame(frame)

    database.save_frame(frame)
    database.save_frame(frame)

    statistics = database.get_mission_statistics(
        frame.mission_id
    )

    assert statistics["frames"] == 1
    assert statistics["observations"] == 1

    database.close()


def test_delete_mission(mission_database):

    database, mission_id = mission_database

    database.delete_mission(mission_id)

    statistics = database.get_mission_statistics(
        mission_id
    )

    assert statistics["frames"] == 0
    assert statistics["observations"] == 0

    assert database.get_telemetry(
        mission_id
    ) == []

def test_cross_thread_database_access():

    from concurrent.futures import ThreadPoolExecutor

    database = DroneDatabase(":memory:")

    simulator = DroneSimulator()
    perception = PerceptionEngine()

    frame = next(
        simulator.generate_frames("normal_patrol")
    )

    frame = perception.process_frame(frame)

    try:

        with ThreadPoolExecutor(max_workers=2) as executor:

            # Save using a different thread.
            executor.submit(
                database.save_frame,
                frame
            ).result()

            # Retrieve using another thread.
            result = executor.submit(
                database.get_mission_statistics,
                frame.mission_id
            ).result()

            assert result["frames"] == 1
            assert result["observations"] == 1

            # Verify cross-thread database closure.
            executor.submit(database.close).result()

    finally:

        database.close()