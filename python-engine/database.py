
import sqlite3
import pandas as pd
from pathlib import Path

# =====================================
# DATABASE CONFIGURATION
# =====================================

BASE_DIR = Path(__file__).resolve().parent

RESULT_PATH = BASE_DIR / "anomaly_results.csv"

DATABASE_PATH = BASE_DIR / "cybersleuth.db"


# =====================================
# CREATE DATABASE
# =====================================

def create_database():

    print("Starting CyberSleuth Database Setup...")

    if not RESULT_PATH.exists():
        print("Error: anomaly_results.csv not found!")
        return

    # Load AI analysis results
    df = pd.read_csv(RESULT_PATH)

    # Connect to SQLite database
    connection = sqlite3.connect(DATABASE_PATH)

    cursor = connection.cursor()

    # Create security events table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS security_events (
            event_id INTEGER PRIMARY KEY,
            timestamp TEXT,
            username TEXT,
            source_ip TEXT,
            event_type TEXT,
            status TEXT,
            device TEXT,
            prediction INTEGER,
            analysis TEXT
        )
    """)

    # Insert security events
    for _, row in df.iterrows():

        cursor.execute("""
            INSERT OR REPLACE INTO security_events (
                event_id,
                timestamp,
                username,
                source_ip,
                event_type,
                status,
                device,
                prediction,
                analysis
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            int(row["event_id"]),
            str(row["timestamp"]),
            str(row["username"]),
            str(row["source_ip"]),
            str(row["event_type"]),
            str(row["status"]),
            str(row["device"]),
            int(row["prediction"]),
            str(row["analysis"])
        ))

    # Commit changes
    connection.commit()

    # Display database statistics
    cursor.execute("SELECT COUNT(*) FROM security_events")
    total_events = cursor.fetchone()[0]

    cursor.execute("""
        SELECT COUNT(*)
        FROM security_events
        WHERE prediction = -1
    """)

    anomaly_count = cursor.fetchone()[0]

    print("\nDatabase Setup Completed!")

    print("Total Events:", total_events)

    print("Anomalous Events:", anomaly_count)

    print("Database Location:", DATABASE_PATH)

    connection.close()


# =====================================
# MAIN
# =====================================

if __name__ == "__main__":
    create_database()
