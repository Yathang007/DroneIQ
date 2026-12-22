
import sqlite3
import json
from threading import RLock

from pathlib import Path

from config import DATABASE_PATH
from models import VideoFrame, SecurityEvent, SecurityAlert


class DroneDatabase:
    """SQLite storage and searchable mission memory."""

    def __init__(self, db_path=DATABASE_PATH):

        self.db_path = str(db_path)

        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(
                parents=True,
                exist_ok=True
            )

        self._lock = RLock()

        self.connection = sqlite3.connect(
            self.db_path,
            check_same_thread=False,
            timeout=30.0
        )

        self.connection.row_factory = sqlite3.Row

        self.connection.execute(
            "PRAGMA foreign_keys = ON"
        )

        self.connection.execute(
            "PRAGMA journal_mode = WAL"
        )

        self.initialize_database()

    def initialize_database(self):
        """Create database tables and search indexes."""

        self.connection.executescript("""

        CREATE TABLE IF NOT EXISTS frames (
            mission_id TEXT NOT NULL,
            frame_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            description TEXT,
            source TEXT,

            PRIMARY KEY (mission_id, frame_id)
        );

        CREATE TABLE IF NOT EXISTS telemetry (
            mission_id TEXT NOT NULL,
            frame_id TEXT NOT NULL,
            drone_id TEXT,
            timestamp TEXT,
            latitude REAL,
            longitude REAL,
            altitude REAL,
            battery REAL,
            zone TEXT,
            speed REAL,
            heading REAL,
            status TEXT,

            PRIMARY KEY (mission_id, frame_id),

            FOREIGN KEY (mission_id, frame_id)
                REFERENCES frames(mission_id, frame_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS observations (
            observation_id INTEGER PRIMARY KEY AUTOINCREMENT,
            mission_id TEXT NOT NULL,
            frame_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            track_id TEXT NOT NULL,
            object_type TEXT,
            label TEXT,
            zone TEXT,
            color TEXT,
            confidence REAL,
            activity TEXT,
            authorized INTEGER,
            bbox TEXT,
            source TEXT,

            UNIQUE (mission_id, frame_id, track_id),

            FOREIGN KEY (mission_id, frame_id)
                REFERENCES frames(mission_id, frame_id)
                ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS events (
            event_id TEXT PRIMARY KEY,
            mission_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            event_type TEXT,
            description TEXT,
            zone TEXT,
            track_id TEXT,
            object_type TEXT,
            duration_seconds REAL,
            evidence_frames TEXT
        );

        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            mission_id TEXT NOT NULL,
            timestamp TEXT NOT NULL,
            rule_name TEXT,
            severity TEXT,
            risk_score INTEGER,
            title TEXT,
            description TEXT,
            zone TEXT,
            recommendation TEXT,
            track_id TEXT,
            status TEXT,
            last_updated TEXT,
            resolved_at TEXT,
            evidence_frames TEXT,
            risk_factors TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_frames_time
        ON frames(mission_id, timestamp);

        CREATE INDEX IF NOT EXISTS idx_objects_type
        ON observations(mission_id, object_type);

        CREATE INDEX IF NOT EXISTS idx_objects_track
        ON observations(mission_id, track_id, timestamp);

        CREATE INDEX IF NOT EXISTS idx_objects_zone
        ON observations(mission_id, zone);

        CREATE INDEX IF NOT EXISTS idx_objects_time
        ON observations(mission_id, timestamp);

        CREATE INDEX IF NOT EXISTS idx_events_time
        ON events(mission_id, timestamp);

        CREATE INDEX IF NOT EXISTS idx_alerts_status
        ON alerts(mission_id, status);

        """)

        self.connection.commit()

    @staticmethod
    def serialize_time(value):

        if value is None:
            return None

        if hasattr(value, "isoformat"):
            return value.isoformat()

        return str(value)

    def save_frame(self, frame: VideoFrame):
        """Atomically store a frame, telemetry and observations."""

        timestamp = self.serialize_time(
            frame.timestamp
        )

        telemetry = frame.telemetry

        with self._lock, self.connection:

            self.connection.execute("""

                INSERT INTO frames (
                    mission_id,
                    frame_id,
                    timestamp,
                    description,
                    source
                )

                VALUES (?, ?, ?, ?, ?)

                ON CONFLICT(mission_id, frame_id)
                DO UPDATE SET
                    timestamp = excluded.timestamp,
                    description = excluded.description,
                    source = excluded.source

            """, (
                frame.mission_id,
                frame.frame_id,
                timestamp,
                frame.description,
                frame.source
            ))

            self.connection.execute("""

                INSERT OR REPLACE INTO telemetry
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            """, (
                frame.mission_id,
                frame.frame_id,
                telemetry.drone_id,
                self.serialize_time(telemetry.timestamp),
                telemetry.latitude,
                telemetry.longitude,
                telemetry.altitude,
                telemetry.battery,
                telemetry.zone,
                telemetry.speed,
                telemetry.heading,
                telemetry.status
            ))

            # Replace observations if a frame is reprocessed.
            self.connection.execute("""

                DELETE FROM observations
                WHERE mission_id = ? AND frame_id = ?

            """, (
                frame.mission_id,
                frame.frame_id
            ))

            for obj in frame.objects:

                self.connection.execute("""

                    INSERT INTO observations (
                        mission_id,
                        frame_id,
                        timestamp,
                        track_id,
                        object_type,
                        label,
                        zone,
                        color,
                        confidence,
                        activity,
                        authorized,
                        bbox,
                        source
                    )

                    VALUES (
                        ?, ?, ?, ?, ?, ?, ?,
                        ?, ?, ?, ?, ?, ?
                    )

                """, (
                    frame.mission_id,
                    frame.frame_id,
                    timestamp,
                    obj.track_id,
                    obj.object_type,
                    obj.label,
                    obj.zone,
                    obj.color,
                    obj.confidence,
                    obj.activity,
                    obj.authorized,
                    json.dumps(obj.bbox),
                    obj.source
                ))

    def save_event(self, event: SecurityEvent):
        """Store a meaningful activity or security event."""

        with self._lock, self.connection:

            self.connection.execute("""

                INSERT OR REPLACE INTO events
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)

            """, (
                event.event_id,
                event.mission_id,
                self.serialize_time(event.timestamp),
                event.event_type,
                event.description,
                event.zone,
                event.track_id,
                event.object_type,
                event.duration_seconds,
                json.dumps(event.evidence_frames)
            ))

    def save_alert(self, alert: SecurityAlert):
        """Create or update a security incident."""

        with self._lock, self.connection:

            self.connection.execute("""

                INSERT OR REPLACE INTO alerts
                VALUES (
                    ?, ?, ?, ?, ?, ?, ?, ?,
                    ?, ?, ?, ?, ?, ?, ?, ?
                )

            """, (
                alert.alert_id,
                alert.mission_id,
                self.serialize_time(alert.timestamp),
                alert.rule_name,
                alert.severity,
                alert.risk_score,
                alert.title,
                alert.description,
                alert.zone,
                alert.recommendation,
                alert.track_id,
                alert.status,
                self.serialize_time(alert.last_updated),
                self.serialize_time(alert.resolved_at),
                json.dumps(alert.evidence_frames),
                json.dumps(alert.risk_factors)
            ))

    def query(self, sql, parameters=()):
        """Execute a thread-protected parameterized query."""

        with self._lock:

            cursor = self.connection.execute(
            sql, parameters
        )

        return [
            dict(row)
            for row in cursor.fetchall()
        ]

    def search_frames(
        self,
        mission_id,
        object_type=None,
        start_time=None,
        end_time=None,
        zone=None,
        track_id=None,
        limit=1000
    ):
        """Search indexed frames by time or object attributes."""

        sql = """
            SELECT DISTINCT f.*
            FROM frames f

            LEFT JOIN observations o
                ON f.mission_id = o.mission_id
                AND f.frame_id = o.frame_id

            WHERE f.mission_id = ?
        """

        parameters = [mission_id]

        if object_type:

            sql += " AND o.object_type = ?"
            parameters.append(object_type.lower())

        if start_time:

            sql += " AND f.timestamp >= ?"
            parameters.append(
                self.serialize_time(start_time)
            )

        if end_time:

            sql += " AND f.timestamp <= ?"
            parameters.append(
                self.serialize_time(end_time)
            )

        if zone:

            sql += " AND o.zone = ?"
            parameters.append(zone)

        if track_id:

            sql += " AND o.track_id = ?"
            parameters.append(track_id)

        sql += " ORDER BY f.timestamp, f.frame_id LIMIT ?"

        parameters.append(
            max(1, min(int(limit), 10000))
        )

        return self.query(sql, parameters)

    def get_observations(
        self,
        mission_id,
        object_type=None,
        track_id=None
    ):
        """Retrieve individual object observations."""

        sql = """
            SELECT *
            FROM observations
            WHERE mission_id = ?
        """

        parameters = [mission_id]

        if object_type:

            sql += " AND object_type = ?"
            parameters.append(object_type.lower())

        if track_id:

            sql += " AND track_id = ?"
            parameters.append(track_id)

        sql += " ORDER BY timestamp, observation_id"

        return self.query(sql, parameters)

    def get_object_history(
        self,
        mission_id,
        track_id
    ):
        """Retrieve the chronological history of one object."""

        return self.get_observations(
            mission_id,
            track_id=track_id
        )

    def get_unique_objects(self, mission_id):
        """Return distinct tracked objects."""

        return self.query("""

            SELECT
                track_id,
                object_type,
                label,
                MIN(timestamp) AS first_seen,
                MAX(timestamp) AS last_seen,
                COUNT(*) AS observation_count

            FROM observations

            WHERE mission_id = ?

            GROUP BY track_id, object_type, label

            ORDER BY first_seen

        """, (mission_id,))

    def get_events(
        self,
        mission_id,
        event_type=None
    ):
        """Retrieve mission events."""

        sql = """
            SELECT *
            FROM events
            WHERE mission_id = ?
        """

        parameters = [mission_id]

        if event_type:

            sql += " AND event_type = ?"
            parameters.append(event_type)

        sql += " ORDER BY timestamp, event_id"

        return self.query(sql, parameters)

    def get_alerts(
        self,
        mission_id,
        severity=None,
        status=None
    ):
        """Retrieve filtered security incidents."""

        sql = """
            SELECT *
            FROM alerts
            WHERE mission_id = ?
        """

        parameters = [mission_id]

        if severity:

            sql += " AND severity = ?"
            parameters.append(severity.upper())

        if status:

            sql += " AND status = ?"
            parameters.append(status.upper())

        sql += " ORDER BY timestamp DESC"

        return self.query(sql, parameters)

    def get_telemetry(self, mission_id):
        """Retrieve chronological drone telemetry."""

        return self.query("""

            SELECT *
            FROM telemetry
            WHERE mission_id = ?
            ORDER BY timestamp

        """, (mission_id,))

    def get_missions(self):
        """Return all indexed missions."""

        return self.query("""

            SELECT
                mission_id,
                MIN(timestamp) AS start_time,
                MAX(timestamp) AS end_time,
                COUNT(*) AS frame_count

            FROM frames

            GROUP BY mission_id

            ORDER BY start_time DESC

        """)

    def get_mission_statistics(self, mission_id):
        """Calculate dashboard metrics."""

        statistics = {}

        tables = [
            "frames",
            "observations",
            "events",
            "alerts"
        ]

        for table in tables:

            result = self.query(
                f"""
                SELECT COUNT(*) AS total
                FROM {table}
                WHERE mission_id = ?
                """,
                (mission_id,)
            )

            statistics[table] = result[0]["total"]

        result = self.query("""

            SELECT COUNT(DISTINCT track_id) AS total
            FROM observations
            WHERE mission_id = ?

        """, (mission_id,))

        statistics["unique_objects"] = result[0]["total"]

        result = self.query("""

            SELECT COUNT(*) AS total
            FROM alerts
            WHERE mission_id = ?
            AND status = 'ACTIVE'

        """, (mission_id,))

        statistics["active_alerts"] = result[0]["total"]

        return statistics

    def delete_mission(self, mission_id):
        """Delete all records belonging to one mission."""

        with self._lock, self.connection:

            for table in ("alerts", "events", "frames"):

                self.connection.execute(
                    f"DELETE FROM {table} WHERE mission_id = ?",
                    (mission_id,)
                )

    def close(self):
        """Safely close the database connection."""

        with self._lock:
            self.connection.close()


def main():

    from simulator import DroneSimulator
    from perception import PerceptionEngine

    simulator = DroneSimulator()
    perception = PerceptionEngine()

    # In-memory database for isolated testing.
    database = DroneDatabase(":memory:")

    mission_id = None

    print("=" * 65)
    print("DroneIQ - Database and Frame Indexing")
    print("=" * 65)

    try:

        for frame in simulator.generate_frames(
            "normal_patrol"
        ):

            frame = perception.process_frame(frame)

            database.save_frame(frame)

            mission_id = frame.mission_id

        print("\nMission ID:", mission_id)

        print("\nMission statistics:")

        for key, value in (
            database.get_mission_statistics(
                mission_id
            ).items()
        ):
            print(f"  {key}: {value}")

        print("\nSearching for truck frames:")

        results = database.search_frames(
            mission_id,
            object_type="truck"
        )

        for row in results:

            print(
                f"  {row['frame_id']} | "
                f"{row['timestamp']}"
            )

        print("\nMatching frames:", len(results))

        print("\nUnique tracked objects:")

        for obj in database.get_unique_objects(
            mission_id
        ):

            print(
                f"  {obj['track_id']} | "
                f"{obj['label']} | "
                f"Observations: "
                f"{obj['observation_count']}"
            )

        print("\nDatabase test completed successfully.")

    finally:

        database.close()


if __name__ == "__main__":
    main()
