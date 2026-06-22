USB Shield - Cybersecurity Monitor

User & Developer Guide

Welcome to USB Shield, a real-time USB monitoring and antivirus application built with Python and CustomTkinter. This application automatically detects connected USB drives, scans them for threats using the ClamAV engine, and quarantines malicious files.

📁 Project Structure

To run this project correctly, your folder structure should look like this:

USB_Shield/
│
├── main.py                 # Main application entry point
├── database.py             # Database management
├── scanner.py              # ClamAV scanning logic
├── usb_monitor.py          # Windows USB detection service
├── quarantine.py           # File quarantine management
── logger.py               # Logging utilities
── clean_all.py            # Utility script to clear database logs
│
├── assets/                 # UI Assets (Logos)
│   ├── logo.ico
│   └── sidebar_logo.png
│
└── clamav/                 # ⚠️ CRITICAL: Antivirus Engine (Must be created manually)
    ├── clamscan.exe
    ├── freshclam.exe
    ├── *.dll files
    └── database/           # Virus definitions (main.cvd, daily.cvd, bytecode.cvd)

🛠️ Step 1: Prerequisites

Before running the application, ensure you have the following installed on your Windows PC:

  1. Python 3.8 or higher (64-bit recommended): Download Python
         - Make sure to check "Add Python to PATH" during installation.
  2. Windows 10 or Windows 11 (The app uses Windows-specific APIs for USB monitoring).

📦 Step 2: Install Dependencies

Open your Command Prompt (CMD) or Terminal, navigate to the project folder, and install the required Python libraries:

        -> pip install customtkinter psutil wmi pywin32 Pillow
        (Optional but recommended for building the .exe later):

        -> pip install pyinstaller

🦠 Step 3: Setting up the Antivirus Engine (ClamAV)

Why is the clamav folder missing?
The ClamAV antivirus engine and its virus definition databases are too large to host on GitHub. You must download and set them up manually.

How to set it up:

  1. Download the ClamAV installer for Windows from the official site: ClamAV Downloads
  2. Install it, or extract the portable version.
  3. Create a folder named clamav in the root directory of this project (next to main.py).
  4. Copy the following files from your ClamAV installation into this new clamav folder:
      - clamscan.exe
      - freshclam.exe
      - All .dll files (e.g., libclamav.dll, libcurl.dll, etc.)
  5. Inside the clamav folder, create a subfolder named database.
  6. Open CMD inside the clamav folder and run freshclam.exe to download the latest virus definitions into the database folder.

Note: Without this folder, the application will launch, but scans will fail with a "ClamAV not found" error.

Step 4: Running the Application

Method A: Running from Source (Development)

  1. Open Command Prompt in the project folder.
  2. Run the following command (Administrator privileges are recommended for full USB access):
         -> python main.py
Method B: Building the Executable (Production)

To create a standalone .exe file that doesn't require Python to be installed:

  1. Ensure your assets and clamav folders are in the root directory.
  2. Run the following PyInstaller command:
        -> pyinstaller --noconsole --onedir --icon=assets/logo.ico --add-data "assets;assets" --name "USB Shield" main.py
  3. Go to the newly created dist folder.
  4. Important: Copy the clamav folder into the dist/USB Shield/ directory (next to USB Shield.exe).
  5. Run USB Shield.exe.

🧪 Step 5: Testing the Application

To verify that the antivirus scanning and quarantine features are working safely, use the EICAR test file. This is a harmless file recognized by all antivirus engines.

  1. Open Notepad.
  2. Paste this exact string:
        -> X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*
  3. Save the file as eicar.com (ensure you select "All Files" in the save dialog).
  4. Plug in a USB drive and copy eicar.com onto it.
  5. Wait for USB Shield to detect the drive. It should automatically scan, detect the "virus," and move it to the Quarantine folder.

🧹 Utility Scripts

clean_all.py

If your database gets cluttered with old logs or scan history, you can reset it.

  1. Close the USB Shield application.
  2. Run:
        -> python clean_all.py
  3. This will clear the logs, scans, threats, and usb_devices tables in the database.

⚠️ Troubleshooting

  1. "ClamAV not found" error in logs:
        - Ensure the clamav folder is in the exact same directory as main.py (or the .exe).
        - Ensure clamscan.exe is directly inside the clamav folder, not in a subfolder.
  2. The application is blocked by Windows SmartScreen:
        - Right-click USB Shield.exe -> Properties -> Check the Unblock box at the bottom -> Click Apply.
  3. USB drives are not detected automatically:
        - Run the application as Administrator. Windows restricts hardware monitoring for standard users.
        - Ensure wmi and pywin32 are installed correctly.
  4. The application runs slowly:
        - Add the project folder to your Windows Defender Exclusions list. Windows Defender might be scanning the app while the app is trying to scan files, causing a conflict.
