import psutil
import wmi
import pythoncom # Required for WMI in threads
import threading
import time
from logger import log_to_db
from database import add_usb_device, remove_usb_device

class USBMonitor:
    def __init__(self, on_connect_callback, on_disconnect_callback):
        self.on_connect = on_connect_callback
        self.on_disconnect = on_disconnect_callback
        self.active_drives = {}
        self.running = False
        self.thread = None

    def get_usb_details(self, drive_letter):
        """Uses WMI to get the actual USB device name and capacity."""
        name = f"USB Drive ({drive_letter})"
        capacity = 0.0
        
        try:
            # WMI is safe here because CoInitialize was called in monitor_loop
            c = wmi.WMI()
            drive_letter_clean = drive_letter.replace(":\\", "").replace(":", "")
            
            for disk in c.Win32_DiskDrive():
                if disk.InterfaceType == "USB":
                    for partition in disk.associators("Win32_DiskDriveToDiskPartition"):
                        for logical_disk in partition.associators("Win32_LogicalDiskToPartition"):
                            if logical_disk.DeviceID == f"{drive_letter_clean}:":
                                name = disk.Caption.strip()
                                capacity = round(int(disk.Size) / (1024**3), 2)
                                return name, capacity
        except Exception as e:
            log_to_db("WARN", f"WMI lookup failed: {e}")
            
        # Fallback to psutil
        for part in psutil.disk_partitions():
            if part.device.startswith(drive_letter):
                try:
                    usage = psutil.disk_usage(part.device)
                    capacity = round(usage.total / (1024**3), 2)
                except Exception:
                    pass
        return name, capacity

    def monitor_loop(self):
        """Background loop to detect USB connections and disconnections."""
        # CRITICAL: Initialize COM for this specific thread
        pythoncom.CoInitialize()
        
        while self.running:
            try:
                current_drives = set()
                for part in psutil.disk_partitions():
                    # Added 'D' to the list since your USB is on D:
                    if 'removable' in part.opts or part.device[0] in ['D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X', 'Y', 'Z']:
                        if part.fstype and part.fstype not in ['']: 
                            current_drives.add(part.device)

                # Check for new connections
                for drive in current_drives:
                    if drive not in self.active_drives:
                        name, capacity = self.get_usb_details(drive)
                        self.active_drives[drive] = name
                        add_usb_device(name, drive, capacity)
                        log_to_db("INFO", f"USB Connected: {name} at {drive}")
                        if self.on_connect:
                            self.on_connect(name, drive, capacity)

                # Check for disconnections
                disconnected = set(self.active_drives.keys()) - current_drives
                for drive in disconnected:
                    name = self.active_drives.pop(drive)
                    remove_usb_device(drive)
                    log_to_db("INFO", f"USB Disconnected: {name} from {drive}")
                    if self.on_disconnect:
                        self.on_disconnect(name, drive)

            except Exception as e:
                log_to_db("ERROR", f"Monitor loop error: {e}")
            
            time.sleep(2)

    def start(self):
        self.running = True
        self.thread = threading.Thread(target=self.monitor_loop, daemon=True)
        self.thread.start()

    def stop(self):
        self.running = False