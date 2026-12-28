
import pandas as pd
import joblib
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent

MODEL_PATH = BASE_DIR / "model.pkl"


def analyze_uploaded_logs(file_path):

    print("Starting AI Analysis of Uploaded Security Logs...")

    # Load uploaded CSV file
    logs = pd.read_csv(file_path)

    # Convert timestamp
    timestamps = pd.to_datetime(
        logs["timestamp"],
        errors="coerce"
    )

    # Extract security features
    features = pd.DataFrame()

    features["login_hour"] = timestamps.dt.hour

    features["failed_login"] = (
        logs["status"] == "FAILED"
    ).astype(int)

    features["unknown_device"] = (
        logs["device"].astype(str).str.lower() == "unknown"
    ).astype(int)

    features["admin_access"] = (
        logs["event_type"] == "ADMIN_ACCESS"
    ).astype(int)

    features["file_access"] = (
        logs["event_type"] == "FILE_ACCESS"
    ).astype(int)

    # Load existing AI model
    model = joblib.load(MODEL_PATH)

    # Predict unusual events
    predictions = model.predict(features)

    # Prepare results
    results = logs.copy()

    results["prediction"] = predictions

    results["analysis"] = results["prediction"].map({
        1: "Normal",
        -1: "Anomaly - Investigate"
    })

    # Count results
    normal_count = int((predictions == 1).sum())

    anomaly_count = int((predictions == -1).sum())

    flagged_events = results[
        results["prediction"] == -1
    ]

    print("\nAI Analysis Completed!")

    print("Total Events:", len(results))

    print("Normal Events:", normal_count)

    print("Events Flagged:", anomaly_count)

    print("\nFlagged Events:")

    print(
        flagged_events[
            ["event_id", "username", "event_type", "source_ip"]
        ].to_string(index=False)
    )

    return {
        "total_events": len(results),
        "normal_events": normal_count,
        "anomalous_events": anomaly_count,
        "flagged_events": flagged_events.to_dict(
            orient="records"
        )
    }
