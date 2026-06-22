import sqlite3
import os
from datetime import datetime

DB_PATH = "database/logs.db"

def init_db():
    """Initializes the SQLite database and creates tables if they don't exist."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            event_type TEXT,
            details TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS usb_devices (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_name TEXT,
            drive_letter TEXT,
            capacity_gb REAL,
            connected_at TEXT,
            disconnected_at TEXT,
            status TEXT
        )
    ''')
    
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS threats (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            drive_letter TEXT,
            file_path TEXT,
            threat_name TEXT,
            action_taken TEXT
        )
    ''')

    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            drive_letter TEXT,
            files_scanned INTEGER,
            threats_found INTEGER,
            status TEXT
        )
    ''')
    
    conn.commit()
    conn.close()

def log_event(event_type, details):
    """Logs a general event to the database."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO logs (timestamp, event_type, details) VALUES (?, ?, ?)",
                   (timestamp, event_type, details))
    conn.commit()
    conn.close()

def add_usb_device(name, letter, capacity):
    """Adds or updates a USB device, preventing duplicate active entries."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # 1. Check if there's already an active connection for this drive letter
    cursor.execute("SELECT id FROM usb_devices WHERE drive_letter = ? AND status = 'Connected'", (letter,))
    existing = cursor.fetchone()
    
    if existing:
        # Device already recorded as connected, just update the info
        cursor.execute("""
            UPDATE usb_devices 
            SET device_name = ?, capacity_gb = ?, connected_at = ?
            WHERE drive_letter = ? AND status = 'Connected'
        """, (name, capacity, timestamp, letter))
    else:
        # 2. Check if there's a disconnected record we can reactivate
        cursor.execute("SELECT id FROM usb_devices WHERE drive_letter = ? AND status = 'Disconnected'", (letter,))
        disconnected = cursor.fetchone()
        
        if disconnected:
            # Reactivate the old record
            cursor.execute("""
                UPDATE usb_devices 
                SET device_name = ?, capacity_gb = ?, connected_at = ?, disconnected_at = NULL, status = 'Connected'
                WHERE drive_letter = ? AND status = 'Disconnected'
            """, (name, capacity, timestamp, letter))
        else:
            # 3. Brand new device, insert it
            cursor.execute("""
                INSERT INTO usb_devices (device_name, drive_letter, capacity_gb, connected_at, status) 
                VALUES (?, ?, ?, ?, 'Connected')
            """, (name, letter, capacity, timestamp))
    
    conn.commit()
    conn.close()
    log_event("USB_CONNECTED", f"{name} ({letter})")

def remove_usb_device(letter):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("UPDATE usb_devices SET disconnected_at = ?, status = 'Disconnected' WHERE drive_letter = ? AND status = 'Connected'",
                   (timestamp, letter))
    conn.commit()
    conn.close()
    log_event("USB_DISCONNECTED", f"Drive {letter}")

def add_threat(drive_letter, file_path, threat_name, action):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO threats (timestamp, drive_letter, file_path, threat_name, action_taken) VALUES (?, ?, ?, ?, ?)",
                   (timestamp, drive_letter, file_path, threat_name, action))
    conn.commit()
    conn.close()
    log_event("THREAT_DETECTED", f"{threat_name} in {file_path}")

def add_scan_record(drive_letter, files_scanned, threats_found, status):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    cursor.execute("INSERT INTO scans (timestamp, drive_letter, files_scanned, threats_found, status) VALUES (?, ?, ?, ?, ?)",
                   (timestamp, drive_letter, files_scanned, threats_found, status))
    conn.commit()
    conn.close()

def get_recent_logs(limit=50):
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, event_type, details FROM logs ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_threats():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, drive_letter, file_path, threat_name FROM threats ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_usb_devices():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT device_name, drive_letter, capacity_gb, connected_at, status FROM usb_devices ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows

def get_scan_history():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT timestamp, drive_letter, files_scanned, threats_found, status FROM scans ORDER BY id DESC")
    rows = cursor.fetchall()
    conn.close()
    return rows