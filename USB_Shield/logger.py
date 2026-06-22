import logging
import os
from database import log_event

# Configure standard file/console logging
os.makedirs("logs", exist_ok=True)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.FileHandler("logs/usb_shield.log"),
        logging.StreamHandler()
    ]
)

def info(msg):
    logging.info(msg)

def error(msg):
    logging.error(msg)

def log_to_db(event_type, details):
    """Wrapper to log to both console/file and SQLite database."""
    info(f"{event_type}: {details}")
    try:
        log_event(event_type, details)
    except Exception as e:
        error(f"Failed to write to database: {e}")