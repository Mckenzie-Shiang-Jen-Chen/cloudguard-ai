import unittest
import pandas as pd
from cloudguard.scoring import combine, compare, priority
from cloudguard.features import KEYS

def event(event_id, minute, user):
    return {
        "eventID": event_id, "eventTime": f"2026-10-01T10:{minute:02}:00Z",
        "userIdentity": {"userName": user}, "eventName": "ConsoleLogin",
        "eventSource": "signin.amazonaws.com",
    }

def score(user, minute, alert):
    return {"principal": user, "window_start": f"2026-10-01T10:{minute:02}:00Z",
            "event_count": 1, "ml_alert": alert,
            "anomaly_margin": 0.1 if alert else -0.1}

class TestScoring(unittest.TestCase):
    def test_priority(self):
        self.assertEqual(priority([], False), 0)
        self.assertEqual(priority([], True), 35)
        self.assertEqual(priority(["Medium"], False), 55)
        self.assertEqual(priority(["High", "Medium"], True), 90)
        self.assertEqual(priority(["Critical"], True), 100)

    def test_one_burst_crosses_users_and_windows(self):
        events = [event("a", 14, "Alex"), event("b", 15, "Sam")]
        scores = pd.DataFrame([score("Sam", 15, True), score("Alex", 0, False)])
        burst = {"rule_id": "DET-001", "event_ids": ["a", "b"], "severity": "Medium"}
        rows = combine(events, scores, [burst])
        self.assertEqual(rows["hybrid_alert"].sum(), 1)
        self.assertEqual(rows.loc[0, "principal"], "Sam")
        self.assertEqual(rows.loc[0, "source"], "both")
        self.assertEqual(rows.loc[0, "rule_event_ids"], "a|b")
        self.assertEqual(rows.loc[0, "window_event_ids"], "b")

    def test_two_rules_one_window(self):
        events = [event("a", 1, "Alex"), event("b", 4, "Alex")]
        scores = pd.DataFrame([{**score("Alex", 0, False), "event_count": 2}])
        alerts = [{"rule_id": "DET-002", "event_id": "a", "severity": "High"},
                  {"rule_id": "DET-003", "event_id": "b", "severity": "Critical"}]
        rows = combine(events, scores, alerts)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows.loc[0, "rule_ids"], "DET-002|DET-003")
        self.assertEqual(rows.loc[0, "risk_score"], 95)

    def test_unknown_evidence_rejected(self):
        with self.assertRaisesRegex(ValueError, "Unknown evidence"):
            combine([event("a", 1, "Alex")], pd.DataFrame([score("Alex", 0, False)]),
                    [{"rule_id": "DET-003", "event_id": "missing"}])

    def test_evaluation_includes_quiet_windows(self):
        scores = pd.DataFrame([score("Alex", 0, False), score("Sam", 0, True),
                               score("Kim", 0, False)])
        events = [event(name, 1, name) for name in ("Alex", "Sam", "Kim")]
        alerts = [{"rule_id": "DET-002", "event_id": "Alex", "severity": "High"}]
        rows = combine(events, scores, alerts)
        labels = scores[KEYS].copy()
        labels["suspicious"] = [1, 1, 0]
        labels["scenario"] = ["rule", "unusual", "routine"]
        report = compare(rows, labels.iloc[::-1])
        self.assertEqual(report["Hybrid"]["true_negatives"], 1)
        self.assertEqual(report["Hybrid"]["recall"], 1.0)
        self.assertEqual(report["ML"]["recall"], 0.5)
        self.assertEqual(report["Rules"]["recall"], 0.5)

if __name__ == "__main__":
    unittest.main()