
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

INPUT_PATH = BASE_DIR / "anomaly_results.csv"
OUTPUT_PATH = BASE_DIR / "forensic_timeline.csv"

def generate_timeline():
    print("Starting CyberSleuth Forensic Timeline...")

    df = pd.read_csv(INPUT_PATH)

    # Convert timestamps into date-time format
    df["timestamp"] = pd.to_datetime(
        df["timestamp"], errors="coerce"
    )

    # Remove records with invalid timestamps
    df = df.dropna(subset=["timestamp"])

    # Arrange events chronologically
    timeline = df.sort_values("timestamp").copy()

    # Add investigation status
    timeline["investigation_status"] = timeline["prediction"].map({
        1: "Normal Event",
        -1: "Flagged for Investigation"
    })

    # Select useful timeline columns
    timeline = timeline[[
        "event_id",
        "timestamp",
        "username",
        "event_type",
        "source_ip",
        "device",
        "investigation_status"
    ]]

    # Save timeline
    timeline.to_csv(OUTPUT_PATH, index=False)

    print("\nForensic Timeline Generated!")
    print("\nChronological Security Events:\n")

    print(timeline.to_string(index=False))

    print("\nTotal timeline events:", len(timeline))
    print("Timeline saved to:", OUTPUT_PATH)

if __name__ == "__main__":
    generate_timeline()