
import pandas as pd
from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
DATASET_PATH = BASE_DIR.parent / "sample-data" / "security_logs.csv"


def extract_features():

    print("Starting CyberSleuth Feature Extraction...")

    # Load security logs
    df = pd.read_csv(DATASET_PATH)

    # Convert timestamp into datetime
    df["timestamp"] = pd.to_datetime(df["timestamp"])

    # Extract login hour
    df["login_hour"] = df["timestamp"].dt.hour

    # Convert failed login into numerical value
    df["failed_login"] = (
        df["status"] == "FAILED"
    ).astype(int)

    # Identify unknown devices
    df["unknown_device"] = (
        df["device"] == "Unknown"
    ).astype(int)

    # Identify admin access
    df["admin_access"] = (
        df["event_type"] == "ADMIN_ACCESS"
    ).astype(int)

    # Identify file access
    df["file_access"] = (
        df["event_type"] == "FILE_ACCESS"
    ).astype(int)

    # Select numerical features for machine learning
    features = df[
        [
            "login_hour",
            "failed_login",
            "unknown_device",
            "admin_access",
            "file_access"
        ]
    ]

    print("\nFeature extraction completed!")

    print("\nExtracted features:")
    print(features.head(10))

    print("\nTotal records:", len(features))
    print("Total features:", len(features.columns))

    # Save extracted features
    output_path = BASE_DIR / "extracted_features.csv"
    features.to_csv(output_path, index=False)

    print("\nFeatures saved to:", output_path)


if __name__ == "__main__":
    extract_features()
