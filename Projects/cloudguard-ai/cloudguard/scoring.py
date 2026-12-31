from collections import defaultdict
import json

import pandas as pd

from cloudguard.anomaly import evaluate, train_and_score
from cloudguard.detection import (
    detect_failed_login_bursts, detect_root_login_without_mfa,
    detect_stop_logging, detect_admin_policy_attachment,
    detect_root_access_key_creation,
)
from cloudguard.features import DATA, KEYS, build_features
from cloudguard.ingestion import load_cloudtrail_logs
from cloudguard.normalization import normalize_event

DETECTORS = (
    detect_failed_login_bursts, detect_root_login_without_mfa,
    detect_stop_logging, detect_admin_policy_attachment,
    detect_root_access_key_creation,
)
# Local triage policy. Points rank the review queue, not attack probabilities.
POINTS = {"Medium": 55, "High": 80, "Critical": 95}

def priority(severities, ml_alert):
    # calculate a risk score for suspicious activity so that security analysis know which alerts to investigate first
    strongest = max((POINTS[s] for s in severities), default=0)
    if strongest == 0:
        return 35 if ml_alert else 0
    return min(100, strongest + (10 if ml_alert else 0))

def combine(events, scores, alerts):
    # merge the results of rule based threat detection and machine learning anomaly detection into one unified security dataset
    by_id = {}
    windows = defaultdict(list)
    for raw in events:
        event = normalize_event(raw)
        eid = event["event_id"]
        if eid in by_id:
            raise ValueError(f"Duplicate event ID: {eid}")
        stamp = pd.to_datetime(event["event_time"], utc=True)
        start = stamp.floor("15min").strftime("%Y-%m-%dT%H:%M:%SZ")
        key = (start, event["principal"])
        by_id[eid] = key
        windows[key].append(eid)

    # A burst may involve several users or cross a time boundary. Count it
    # once, where the threshold was reached, and retain all supporting IDs.
    matches = defaultdict(list)
    for alert in alerts:
        ids = alert.get("event_ids") or [alert.get("event_id")]
        if any(eid not in by_id for eid in ids):
            raise ValueError(f"Unknown evidence for {alert['rule_id']}")
        matches[by_id[ids[-1]]].append((alert, ids))

    keys = list(scores[KEYS].itertuples(index=False, name=None))
    if len(keys) != len(windows) or set(keys) != set(windows):
        raise ValueError("Expected exactly one model score per event window.")
    result = []
    for row, key in zip(scores.to_dict("records"), keys):
        hits = matches[key]
        ml = bool(row["ml_alert"])
        if row["event_count"] != len(windows[key]):
            raise ValueError(f"Event count mismatch for {key}")
        row["rule_alert"] = bool(hits)
        row["hybrid_alert"] = ml or bool(hits)
        row["source"] = ("both" if ml else "rules") if hits else ("ml" if ml else "none")
        row["risk_score"] = priority([a["severity"] for a, _ in hits], ml)
        row["rule_ids"] = "|".join(sorted({a["rule_id"] for a, _ in hits}))
        row["rule_event_ids"] = "|".join(sorted({eid for _, ids in hits for eid in ids}))
        row["window_event_ids"] = "|".join(sorted(windows[key]))
        result.append(row)
    return pd.DataFrame(result).sort_values(
        ["risk_score", "anomaly_margin", "window_start", "principal"],
        ascending=[False, False, True, True],
    ).reset_index(drop=True)

def compare(windows, labels):
    # Only this reporting step sees the labels. Compare identical windows.
    results = {}
    for name, field in [("Rules", "rule_alert"), ("ML", "ml_alert"),
                        ("Hybrid", "hybrid_alert")]:
        # Reuse the existing evaluator, which expects a column called ml_alert.
        decisions = windows[KEYS].copy()
        decisions["ml_alert"] = windows[field]
        results[name] = evaluate(decisions, labels)
    return results

def main():
    paths = [DATA / x for x in ("train.json", "evaluation.json", "evaluation_labels.csv")]
    if not all(p.is_file() for p in paths):
        raise SystemExit("Missing data. Run python -m scripts.generate_dataset --check first.")
    train, events = [load_cloudtrail_logs(p) for p in paths[:2]]
    if {e["eventID"] for e in train} & {e["eventID"] for e in events}:
        raise ValueError("Training and evaluation share event IDs.")

    # Rebuild features and refit in memory so predictions match the raw events.
    scores, _ = train_and_score(build_features(train), build_features(events))
    alerts = [alert for detect in DETECTORS for alert in detect(events)]
    windows = combine(events, scores, alerts)
    metrics = compare(windows, pd.read_csv(paths[2]))

    queue = windows.loc[windows["hybrid_alert"]]
    queue.to_csv(DATA / "hybrid_alerts.csv", index=False)
    (DATA / "hybrid_metrics.json").write_text(
        json.dumps(metrics, indent=2) + "\n", encoding="utf-8"
    )
    print(f"Evaluated {len(windows)} windows. Queued {len(queue)} for review.")
    print("Method    TP  FP  FN  TN  Precision  Recall     F1")
    for name, m in metrics.items():
        print(f"{name:8} {m['true_positives']:3} {m['false_positives']:3} "
              f"{m['false_negatives']:3} {m['true_negatives']:3} "
              f"{m['precision']:9.1%} {m['recall']:7.1%} {m['f1']:6.1%}")
    print("Alert sources:", queue["source"].value_counts().to_dict())
    print(f"Saved hybrid_alerts.csv and hybrid_metrics.json in {DATA}")


if __name__ == "__main__":
    main()
