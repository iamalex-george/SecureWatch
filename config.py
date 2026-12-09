import os


# Main project directory
BASE_DIR = os.path.abspath(os.path.dirname(__file__))


# Database configuration
DATABASE_DIR = os.path.join(BASE_DIR, "database")
DATABASE_PATH = os.path.join(DATABASE_DIR, "securewatch.db")


# Log data directory
DATA_DIR = os.path.join(BASE_DIR, "data")
SAMPLE_LOG_DIR = os.path.join(DATA_DIR, "sample_logs")


# Report storage directory
REPORT_DIR = os.path.join(BASE_DIR, "reports")


# Flask application settings
SECRET_KEY = os.environ.get("SECUREWATCH_SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError(
        "SECUREWATCH_SECRET_KEY environment variable is required."
    )

DEBUG = os.environ.get("SECUREWATCH_DEBUG", "False").lower() in (
    "true", "1", "yes"
)


# File upload settings
MAX_CONTENT_LENGTH = 5 * 1024 * 1024  # 5 MB
ALLOWED_EXTENSIONS = {"jsonl"}
