
import pandas as pd
from pathlib import Path

# Find the sample dataset
BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR.parent / "sample-data" / "security_logs.csv"


def process_logs():

    print("Starting CyberSleuth Log Processor...")

    # Read the CSV file
    df = pd.read_csv(DATASET_PATH)

    print("\n1. Dataset loaded successfully!")
    print("Total records:", len(df))

    # Required columns
    required_columns = [
        "event_id",
        "timestamp",
        "username",
        "source_ip",
        "event_type",
        "status",
        "device"
    ]

    # Check required columns
    missing_columns = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing_columns:
        print("Missing columns:", missing_columns)
        return

    print("\n2. All required columns are present.")

    # Check missing values
    missing_values = df[required_columns].isnull().sum()

    print("\n3. Missing values:")
    print(missing_values)

    # Convert timestamps
    df["timestamp"] = pd.to_datetime(
        df["timestamp"],
        errors="coerce"
    )

    # Check invalid timestamps
    invalid_timestamps = df["timestamp"].isnull().sum()

    # Check duplicate event IDs
    duplicate_ids = df["event_id"].duplicated().sum()

    # Check login status
    valid_statuses = ["SUCCESS", "FAILED"]

    invalid_statuses = (
        ~df["status"].isin(valid_statuses)
    ).sum()

    print("\n4. Data validation results")
    print("Invalid timestamps:", invalid_timestamps)
    print("Duplicate event IDs:", duplicate_ids)
    print("Invalid statuses:", invalid_statuses)

    # Display login statistics
    print("\n5. Login activity summary")

    print(df["status"].value_counts())

    # Display event types
    print("\n6. Event type summary")

    print(df["event_type"].value_counts())

    print("\nCyberSleuth Log Processing Completed!")


if __name__ == "__main__":
    process_logs()
