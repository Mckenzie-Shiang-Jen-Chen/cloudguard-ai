import unittest

import pandas as pd

from cloudguard.anomaly import evaluate, train_and_score
from cloudguard.features import KEYS


def windows(day):
    return pd.DataFrame({
        "principal": ["demo-user"] * 4,
        "window_start": [f"2026-10-{day:02d}T10:{minute:02d}:00Z"
                         for minute in (0, 15, 30, 45)],
        "event_count": [3, 5, 4, 7],
        "failed_login_count": [0, 0, 0, 1],
        "unique_ip_count": [1] * 4,
        "unique_region_count": [1, 1, 1, 2],
        "iam_change_count": [0, 1, 0, 0],
        "unique_action_count": [2, 3, 3, 4],
    })

class TestAnomaly(unittest.TestCase):
    def test_training_only_feature_selection_and_no_labels(self):
        train, later = windows(1), windows(2)
        train["suspicious"] = [0, 1, 1, 0]
        later["scenario"] = "private evaluation label"
        later.loc[0, "unique_ip_count"] = 3
        scores, columns = train_and_score(train, later)
        self.assertNotIn("suspicious", columns)
        self.assertNotIn("scenario", scores)
        self.assertNotIn("unique_ip_count", columns)
        self.assertTrue(set(KEYS).isdisjoint(columns))
        self.assertTrue(scores["anomaly_margin"].is_monotonic_decreasing)
        self.assertTrue(scores["ml_alert"].eq(scores["anomaly_margin"] > 0).all())

    def test_reject_time_overlap(self):
        with self.assertRaisesRegex(ValueError, "before"):
            train_and_score(windows(1), windows(1))

    def test_reject_bad_counts(self):
        train = windows(1)
        train.loc[0, "event_count"] = -1
        with self.assertRaises(ValueError):
            train_and_score(train, windows(2))

    def test_shuffled_labels_and_metrics(self):
        scored = windows(2)
        scored["ml_alert"] = [True, True, False, False]
        labels = scored[KEYS].copy()
        labels["suspicious"] = [1, 1, 1, 0]
        labels["scenario"] = ["case", "case", "case", "routine"]
        result = evaluate(scored, labels.iloc[::-1])
        self.assertEqual(result["true_positives"], 2)
        self.assertEqual(result["false_positives"], 0)
        self.assertAlmostEqual(result["recall"], 2/3)
        self.assertAlmostEqual(result["f1"], 0.8)
        with self.assertRaises(ValueError):
            evaluate(scored, labels.iloc[:-1])

if __name__ == "__main__":
    unittest.main()