"""Cloudtrail AI: turn synthetic Cloudtrail events into 15 minutes summaries.

From the project root, run python -m cloudtrail.features

"""

from pathlib import Path

import pandas as pd

from cloudguard.ingestion import load_cloudtrail_logs
from cloudguard.normalization import normalize_event

DATA = Path("data/generated")
KEYS = ["window_start", "principal"]
# Use only these numerical measurements as candidate inputs to the model.
FEATURE_COLUMNS = [
    "event_count", "failed_login_count", "unique_ip_count",
    "unique_region_count", "iam_change_count", "unique_action_count",
]

def build_features(events):
    # return one row per active princpal and 15 minutes UTC interval
    if not events:
        raise ValueError("expected at least one event")
    df = pd.DataFrame([normalize_event(event) for event in events])
    if df["event_id"].duplicated().any():
        raise ValueError("Duplicate event ID would inflate the counts.")
    for field in ["principal", "event_name", "event_source", "event_time"]:
        if df[field].isna().any() or df[field].isin(["", "Unknown"]).any():
            raise ValueError(f"Missing {field} in the generated data.")
    # 10:00:00 through 10:14:59 belong to the window beginning at 10:00
    timestamps = pd.to_datetime(df["event_time"], utc=True, errors="raise")
    if timestamps.isna().any():
        raise ValueError("Invalid event timestamp")
    df["window_start"] = timestamps.dt.floor("15min")

    # summing a boolean column counts the rows where the condition is true
    df["failed_login"] = (
        df["event_source"].eq("signin.amazonaws.com")
        & df["event_name"].eq("ConsoleLogin") & df["outcome"].eq("Failure")
    )

    # These are two IAM write operations in our synthetic dataset
    # Count attempts, including deined requests
    df["iam_change"] = (
        df["event_source"].eq("iam.amazonaws.com") 
        & df["event_name"].isin(["AttachUserPolicy", "CreateAccessKey"])           
    )

    # Exclude placeholders from distinct IP and Region counts
    for field in ["source_ip", "aws_region"]:
        df[field] = df[field].replace(["Unknown", ""], pd.NA)

    result = df.groupby(KEYS, as_index=False).agg(
        event_count=("event_id", "size"),
        failed_login_count=("failed_login", "sum"),
        unique_ip_count=("source_ip", "nunique"),
        unique_region_count=("aws_region", "nunique"),
        iam_change_count=("iam_change", "sum"),
        unique_action_count=("event_name", "nunique"),
    )

    if result["event_count"].sum() != len(df):
        raise ValueError("Some events were lost during grouping.")

    # Keep the same UTC timestamp format as evaluation_labels.csv.
    result["window_start"] = result["window_start"].dt.strftime("%Y-%m-%dT%H:%M:%SZ")
    return result[KEYS + FEATURE_COLUMNS]

def main():
    # The training and evaluation sets stay separate throughout this step.
    tables = {}
    seen = set()
    for split in ("train", "evaluation"):
        path = DATA / f"{split}.json"
        if not path.is_file():
            raise SystemExit(f"Missing {path}. Run python -m scripts.generate_dataset first.")
        events = load_cloudtrail_logs(path)
        table = build_features(events)
        ids = {event["eventID"] for event in events}
        if seen.intersection(ids):
            raise ValueError("Training and evaluation share event IDs.")
        seen.update(ids)
        tables[split] = table
        print(f"{split}: {len(events)} events -> {len(table)} windows")
    if tables["train"]["window_start"].max() >= tables["evaluation"]["window_start"].min():
        raise ValueError("Expected training windows to precede evaluation windows.")

    # Read only the two identifying columns. Labels never enter the feature CSVs.
    labels = pd.read_csv(DATA / "evaluation_labels.csv", usecols=KEYS)
    matched = tables["evaluation"][KEYS].merge(
        labels, on=KEYS, how="outer", validate="one_to_one", indicator=True
    )
    if not matched["_merge"].eq("both").all():
        raise ValueError("The evaluation windows do not match the label file.")
    print(f"Matched {len(matched)} evaluation windows to labels.")

    for split, table in tables.items():
        path = DATA / f"{split}_features.csv"
        table.to_csv(path, index=False)
        print(f"Saved {path}")

    counts = tables["train"][FEATURE_COLUMNS].nunique()
    print("Constant training columns:", ", ".join(counts[counts == 1].index) or "none")

if __name__ == "__main__":
    main()