# trail and evaluate a first isolation forest - unsupervised anomaly detection algorithm that finds outliers by measuring how
# easy each point is to separate from the rest of the sata with random splits

import json

import numpy as np
import pandas as pd
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, precision_recall_fscore_support # confusion matrix show the count of each type of correct and incorrect prediction

from cloudguard.features import DATA, FEATURE_COLUMNS, KEYS

# baseline review threshold, chosen before looking at evaluation results
# it does not imply that 5% of events are attacks 

SETTINGS = {"n_estimators": 200, "contamination": 0.05, "random_state": 42}

def validate_windows(table):
    # reject malformed rows instead of sliently filling them with zeros
    missing = set(KEYS + FEATURE_COLUMNS) - set(table.columns)

    if missing:
        raise ValueError(f"Missing columns: {sorted(missing)}")
    if table.empty or table[KEYS].isna().any().any() or table.duplicated(KEYS).any():
        raise ValueError("Expected one row per principle and time window")
    times = pd.to_datetime(table["window_start"], errors="raise", utc=True)
    if times.isna().any() or not times.eq(times.dt.floor("15min")).all():
        raise ValueError("Window starts must be aligned to 15 minutes")
    numbers = table[FEATURE_COLUMNS].apply(pd.to_numeric, errors="raise")
    if not np.isfinite(numbers.to_numpy(dtype=float)).all() or (numbers < 0).any().any():
        raise ValueError("Expected finite, nonegative counts.")
    if (numbers % 1 != 0).any().any() or (numbers["event_count"] == 0).any():
        raise ValueError("Expected integer counts and an active window")
    return times, numbers

def train_and_score(train, evaluation):
    # Fit on training data only and score later windows without labels.
    train_times, x_train = validate_windows(train)
    eval_times, x_eval = validate_windows(evaluation)
    if train_times.max() >= eval_times.min():
        raise ValueError("Training windows must come before evaluation windows.")

    # Only training data determines which features are useful.
    columns = [c for c in FEATURE_COLUMNS if x_train[c].nunique() > 1]
    if not columns:
        raise ValueError("All training features are constant.")
    model = IsolationForest(**SETTINGS)
    model.fit(x_train[columns])

    # sklearn's decision_function is negative for outliers. Flip the sign
    # to make the most unusual items sort to the top. This is not a probability.
    scored = evaluation[KEYS + FEATURE_COLUMNS].copy()
    scored["anomaly_margin"] = -model.decision_function(x_eval[columns])
    scored["ml_alert"] = scored["anomaly_margin"] > 0
    return scored.sort_values("anomaly_margin", ascending=False, kind="stable"), columns

def evaluate(scored, labels):
    """Use labels only after prediction and align by identity and UTC time."""
    joined = scored.merge(
        labels[KEYS + ["scenario", "suspicious"]], on=KEYS,
        validate="one_to_one", how="outer", indicator=True
    )
    if not joined["_merge"].eq("both").all():
        raise ValueError("Evaluation labels and feature windows do not match.")
    if not joined["suspicious"].isin([0, 1]).all() or joined["scenario"].isna().any():
        raise ValueError("Expected a scenario and a binary label for every window.")

    truth = joined["suspicious"].astype(int)
    predictions = joined["ml_alert"].astype(int)
    tn, fp, fn, tp = confusion_matrix(truth, predictions, labels=[0, 1]).ravel()
    precision, recall, f1, _ = precision_recall_fscore_support(
        truth, predictions, average="binary", zero_division=0
    )
    by_scenario = joined.groupby("scenario")["ml_alert"].agg(["sum", "size"])
    return {
        "true_positives": int(tp), "false_positives": int(fp),
        "false_negatives": int(fn), "true_negatives": int(tn),
        "precision": float(precision), "recall": float(recall), "f1": float(f1),
        "by_scenario": {
            name: {"flagged": int(row["sum"]), "windows": int(row["size"])}
            for name, row in by_scenario.iterrows()
        },
    }

def main():
    paths = [DATA / file for file in (
        "train_features.csv", "evaluation_features.csv", "evaluation_labels.csv"
    )]
    if any(not path.exists() for path in paths):
        raise SystemExit("Run python -m scripts.generate_dataset and then python -m cloudguard.features first.")
    train = pd.read_csv(paths[0])
    evaluation = pd.read_csv(paths[1])
    scored, columns = train_and_score(train, evaluation)
    metrics = evaluate(scored, pd.read_csv(paths[2]))

    report = {
        "dataset": "Synthetic CloudTrail, 15-minute windows",
        "sklearn_version": sklearn.__version__, "settings": SETTINGS,
        "training_windows": len(train), "evaluation_windows": len(evaluation),
        "features": columns, "metrics": metrics,
    }
    scored.to_csv(DATA / "anomaly_scores.csv", index=False)
    (DATA / "anomaly_metrics.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Trained on {len(train)} windows using {len(columns)} features.")
    print(f"Flagged {scored['ml_alert'].sum()} of {len(scored)} evaluation windows.")
    for name, result in metrics["by_scenario"].items():
        print(f"{name:15} {result['flagged']} / {result['windows']} flagged")
    for key in ("precision", "recall", "f1"):
        print(f"{key}: {metrics[key]:.1%}")
    print(f"Saved anomaly_scores.csv and anomaly_metrics.json in {DATA}")


if __name__ == "__main__":
    main()