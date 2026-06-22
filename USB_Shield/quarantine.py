import os
import shutil
import hashlib
from datetime import datetime
from logger import log_to_db

QUARANTINE_DIR = "quarantine"

class QuarantineManager:
    def __init__(self):
        os.makedirs(QUARANTINE_DIR, exist_ok=True)

    def quarantine_file(self, file_path):
        """Moves a malicious file to the quarantine folder and renames it to prevent execution."""
        if not os.path.exists(file_path):
            log_to_db("WARN", f"File not found for quarantine: {file_path}")
            return False

        try:
            # Create a safe filename using hash to avoid collisions and execution
            timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
            original_name = os.path.basename(file_path)
            hash_val = hashlib.md5(file_path.encode()).hexdigest()[:8]
            safe_name = f"{timestamp}_{hash_val}_{original_name}.quarantine"
            
            dest_path = os.path.join(QUARANTINE_DIR, safe_name)
            
            # Move the file
            shutil.move(file_path, dest_path)
            
            # Save original path metadata
            meta_path = dest_path + ".meta"
            with open(meta_path, "w") as f:
                f.write(f"Original Path: {file_path}\n")
                f.write(f"Quarantined At: {datetime.now().isoformat()}\n")
                
            log_to_db("QUARANTINE", f"Moved {file_path} to {dest_path}")
            return True
            
        except Exception as e:
            log_to_db("ERROR", f"Failed to quarantine {file_path}: {e}")
            return False

    def get_quarantined_files(self):
        """Returns a list of quarantined files."""
        files = []
        for f in os.listdir(QUARANTINE_DIR):
            if f.endswith(".quarantine"):
                files.append(f)
        return files

    def restore_file(self, safe_name, restore_path):
        """Restores a file from quarantine (Use with extreme caution)."""
        src = os.path.join(QUARANTINE_DIR, safe_name)
        if os.path.exists(src):
            shutil.move(src, restore_path)
            os.remove(src + ".meta")
            log_to_db("RESTORE", f"Restored {safe_name} to {restore_path}")
            return True
        return False

    def delete_file(self, safe_name):
        """Permanently deletes a quarantined file."""
        src = os.path.join(QUARANTINE_DIR, safe_name)
        if os.path.exists(src):
            os.remove(src)
            if os.path.exists(src + ".meta"):
                os.remove(src + ".meta")
            log_to_db("DELETE", f"Permanently deleted {safe_name}")
            return True
        return False