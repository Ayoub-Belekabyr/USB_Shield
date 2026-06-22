import sqlite3
import os

DB_PATH = "database/logs.db"

if not os.path.exists(DB_PATH):
    print(f"❌ Database not found at: {DB_PATH}")
    exit()

print("Connecting to database...")
conn = sqlite3.connect(DB_PATH)
cursor = conn.cursor()

# List of all tables to clear
tables_to_clear = ['usb_devices', 'scans', 'logs', 'threats']

for table in tables_to_clear:
    try:
        cursor.execute(f"DELETE FROM {table}")
        print(f"✅ Cleared {cursor.rowcount} records from '{table}'.")
    except sqlite3.OperationalError:
        print(f"️  Table '{table}' does not exist, skipping.")

# FIX: Commit the deletions first!
conn.commit()

# Now it's safe to optimize the file size
cursor.execute("VACUUM")
print("✅ Database file optimized.")

conn.close()

print("\n🎉 All history cleared successfully! You can now restart the app.")