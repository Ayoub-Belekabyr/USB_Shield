import subprocess
import os
import re
import sys
import time
from logger import log_to_db
from database import add_threat, add_scan_record

def get_app_directory():
    if getattr(sys, 'frozen', False):
        return os.path.dirname(sys.executable)
    else:
        return os.path.dirname(os.path.abspath(__file__))

APP_DIR = get_app_directory()
CLAMSCAN_PATH = os.path.join(APP_DIR, "clamav", "clamscan.exe")

class Scanner:
    def __init__(self, on_threat_callback, on_scan_complete_callback):
        self.on_threat = on_threat_callback
        self.on_complete = on_scan_complete_callback

    def scan_drive(self, drive_letter):
        # Normalize path to use backslashes
        drive_letter = drive_letter.replace("/", "\\")
        if not drive_letter.endswith("\\"):
            drive_letter += "\\"
        
        # FIX: Wait for drive to be accessible
        for attempt in range(5):  # Try 5 times
            try:
                os.listdir(drive_letter)  # Try to read the drive
                break  # Success, continue with scan
            except PermissionError:
                time.sleep(1)  # Wait and retry
        else:
            log_to_db("ERROR", f"Drive {drive_letter} not accessible after 5 attempts")
            if self.on_complete:
                self.on_complete(0, 0, [])
            return

        log_to_db("SCAN_START", f"Starting scan on {drive_letter}")
        
        if not os.path.exists(CLAMSCAN_PATH):
            error_msg = f"ClamAV not found at: {CLAMSCAN_PATH}."
            log_to_db("ERROR", error_msg)
            add_scan_record(drive_letter, 0, 0, "Failed: ClamAV missing")
            if self.on_complete:
                self.on_complete(0, 0, [])
            return

        try:
            cmd = [CLAMSCAN_PATH, "-r", drive_letter]
            
            # FIX: Add creationflags to hide the console window
            startupinfo = subprocess.STARTUPINFO()
            startupinfo.dwFlags |= subprocess.STARTF_USESHOWWINDOW
            startupinfo.wShowWindow = subprocess.SW_HIDE
            
            process = subprocess.Popen(
                cmd, 
                stdout=subprocess.PIPE, 
                stderr=subprocess.PIPE, 
                text=True, 
                encoding='utf-8', 
                errors='ignore',
                startupinfo=startupinfo,
                creationflags=subprocess.CREATE_NO_WINDOW  # This hides the CMD window
            )
            stdout, stderr = process.communicate()
            
            threats_found = []
            scanned_files = 0
            
            for line in stdout.splitlines():
                if "FOUND" in line:
                    match = re.match(r"^(.*?):\s+(.*?)\s+FOUND$", line.strip())
                    if match:
                        file_path = match.group(1).strip()
                        threat_name = match.group(2).strip()
                        threats_found.append({"file": file_path, "name": threat_name})
                        add_threat(drive_letter, file_path, threat_name, "Quarantined")
                        if self.on_threat:
                            self.on_threat(file_path, threat_name)
                
                elif line.startswith("Scanned files:"):
                    match = re.search(r"Scanned files:\s*(\d+)", line)
                    if match:
                        scanned_files = int(match.group(1))
                        
            if scanned_files == 0 and len(threats_found) > 0:
                scanned_files = len(threats_found)

            status = "Clean" if len(threats_found) == 0 else "Infected"
            add_scan_record(drive_letter, scanned_files, len(threats_found), status)

            log_to_db("SCAN_COMPLETE", f"Scan on {drive_letter} finished. Scanned: {scanned_files}, Threats: {len(threats_found)}")
            
            if self.on_complete:
                self.on_complete(scanned_files, len(threats_found), threats_found)

        except Exception as e:
            log_to_db("ERROR", f"Scan failed on {drive_letter}: {e}")
            add_scan_record(drive_letter, 0, 0, f"Error: {e}")
            if self.on_complete:
                self.on_complete(0, 0, [])