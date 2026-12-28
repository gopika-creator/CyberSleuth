
import pandas as pd
import joblib

from pathlib import Path
from sklearn.ensemble import IsolationForest


# Project file locations
BASE_DIR = Path(__file__).resolve().parent

FEATURES_PATH = BASE_DIR / "extracted_features.csv"

DATASET_PATH = (
    BASE_DIR.parent / "sample-data" / "security_logs.csv"
)

MODEL_PATH = BASE_DIR / "model.pkl"

RESULT_PATH = BASE_DIR / "anomaly_results.csv"


def detect_anomalies():

    print("Starting CyberSleuth AI Anomaly Detection...")

    # Load extracted numerical features
    features = pd.read_csv(FEATURES_PATH)

    # Load original security logs
    logs = pd.read_csv(DATASET_PATH)

    print("\nSecurity features loaded:", len(features))

    # Create Isolation Forest model
    model = IsolationForest(
        n_estimators=100,
        contamination=0.15,
        random_state=42
    )

    # Train the model and predict anomalies
    predictions = model.fit_predict(features)

    # Convert predictions into readable labels
    results = logs.copy()

    results["prediction"] = predictions

    results["analysis"] = results["prediction"].map({
        1: "Normal",
        -1: "Anomaly - Investigate"
    })

    # Save trained model
    joblib.dump(model, MODEL_PATH)

    # Save analysis results
    results.to_csv(RESULT_PATH, index=False)

    # Display summary
    normal_count = (predictions == 1).sum()
    anomaly_count = (predictions == -1).sum()

    print("\nAI Analysis Completed!")

    print("\nNormal events:", normal_count)

    print("Anomalous events:", anomaly_count)

    print("\nEvents flagged for investigation:")

    print(
        results.loc[
            results["prediction"] == -1,
            ["event_id", "username", "timestamp",
             "event_type", "status", "device", "analysis"]
        ].to_string(index=False)
    )

    print("\nModel saved at:", MODEL_PATH)

    print("Results saved at:", RESULT_PATH)


if __name__ == "__main__":
    detect_anomalies()
