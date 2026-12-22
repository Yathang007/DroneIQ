
from pathlib import Path

# Application information
APP_NAME = "DroneIQ"
APP_VERSION = "1.0.0"
APP_DESCRIPTION = "Agentic Drone Security Intelligence"

# Project paths
BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = BASE_DIR / "data"
ASSETS_DIR = BASE_DIR / "assets"

DATABASE_PATH = DATA_DIR / "droneiq.db"
SCENARIO_PATH = DATA_DIR / "scenarios.json"

# Drone configuration
DRONE_ID = "DRONE-001"
DEFAULT_ALTITUDE = 35.0
DEFAULT_BATTERY = 100.0
FRAME_INTERVAL_SECONDS = 30

# Property configuration
PROPERTY_NAME = "Industrial Security Campus"

PROPERTY_ZONES = {
    "dock": {
        "name": "Drone Dock",
        "x": 50,
        "y": 90,
        "restricted": False
    },
    "main_gate": {
        "name": "Main Gate",
        "x": 50,
        "y": 10,
        "restricted": False
    },
    "parking": {
        "name": "Parking Area",
        "x": 20,
        "y": 30,
        "restricted": False
    },
    "warehouse": {
        "name": "Warehouse",
        "x": 20,
        "y": 75,
        "restricted": False
    },
    "garage": {
        "name": "Garage",
        "x": 80,
        "y": 75,
        "restricted": False
    },
    "restricted_zone": {
        "name": "Restricted Zone",
        "x": 80,
        "y": 30,
        "restricted": True
    }
}

# Restricted operating hours
RESTRICTED_START_HOUR = 22
RESTRICTED_END_HOUR = 6

# Security thresholds
LOITERING_THRESHOLD_SECONDS = 180
MAX_OBSERVATION_GAP_SECONDS = 60
REPEATED_ENTRY_THRESHOLD = 2

# Drone safety thresholds
LOW_BATTERY_THRESHOLD = 20
CRITICAL_BATTERY_THRESHOLD = 10
MIN_SAFE_ALTITUDE = 10
TELEMETRY_TIMEOUT_SECONDS = 90

# Risk scoring configuration
RISK_WEIGHTS = {
    "base": 10,
    "after_hours": 25,
    "restricted_zone": 30,
    "loitering": 25,
    "repeated_activity": 10
}

RISK_LEVELS = {
    "LOW": 0,
    "MEDIUM": 30,
    "HIGH": 60,
    "CRITICAL": 80
}

# Supported object categories
OBJECT_TYPES = (
    "person",
    "car",
    "truck",
    "motorcycle",
    "bus",
    "bicycle",
    "unknown"
)

# Supported vehicle categories
VEHICLE_TYPES = (
    "car",
    "truck",
    "motorcycle",
    "bus",
    "bicycle"
)
