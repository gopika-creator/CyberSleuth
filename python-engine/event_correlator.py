
import pandas as pd
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent
RESULT_PATH = BASE_DIR / "anomaly_results.csv"
OUTPUT_PATH = BASE_DIR / "correlated_events.csv"


def correlate_events():
    print("Starting CyberSleuth Event Correlation...")

    df = pd.read_csv(RESULT_PATH)

    # Select events flagged for investigation
    anomalies = df[df["prediction"] == -1].copy()

    if anomalies.empty:
        print("No events available for correlation.")
        return

    anomalies["timestamp"] = pd.to_datetime(
        anomalies["timestamp"], errors="coerce"
    )

    anomalies = anomalies.dropna(subset=["timestamp"])

    # Group events belonging to the same user and source IP
    anomalies["case_id"] = (
        anomalies.groupby(["username", "source_ip"], dropna=False)
        .ngroup() + 1
    )

    anomalies["correlation_reason"] = (
        "Same user and source IP"
    )

    anomalies = anomalies.sort_values(
        ["case_id", "timestamp"]
    )

    anomalies.to_csv(OUTPUT_PATH, index=False)

    print("\nEvent correlation completed!")
    print("\nCorrelated events:")

    print(anomalies[
        ["case_id", "event_id", "username",
         "source_ip", "event_type", "timestamp",
         "correlation_reason"]
    ].to_string(index=False))

    print("\nTotal correlated events:", len(anomalies))
    print("Results saved to:", OUTPUT_PATH)


if __name__ == "__main__":
    correlate_events()
