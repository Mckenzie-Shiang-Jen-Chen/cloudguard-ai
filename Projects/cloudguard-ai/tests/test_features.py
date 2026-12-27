"""Run with python -m pytest tests/test_features.py -v or unittest."""
import unittest

from cloudguard.features import FEATURE_COLUMNS, KEYS, build_features


def login(event_id, time, user="demo", outcome="Failure", ip="192.0.2.1"):
    return {
        "eventID": event_id,
        "eventTime": f"2026-10-01T{time}Z",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "userIdentity": {"type": "IAMUser", "userName": user},
        "responseElements": {"ConsoleLogin": outcome},
        "sourceIPAddress": ip,
        "awsRegion": "us-east-1",
    }

class TestFeatures(unittest.TestCase):
    def test_separate_people_and_window_boundary(self):
        rows = build_features([
            login("a", "10:15:00"),
            login("b", "10:14:59", user="other"),
            login("c", "10:14:59"),
            login("d", "10:00:00", outcome="Success", ip="192.0.2.2"),
        ])
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows["event_count"].sum(), 4)
        demo = rows[rows["principal"] == "demo"]
        self.assertEqual(demo["event_count"].tolist(), [2, 1])
        self.assertEqual(demo["failed_login_count"].tolist(), [1, 1])
        self.assertEqual(demo["unique_ip_count"].tolist(), [2, 1])
        self.assertEqual(demo["window_start"].iloc[1], "2026-10-01T10:15:00Z")

    def test_iam_and_distinct_regions(self):
        change = login("a", "10:01:00")
        change.update(eventSource="iam.amazonaws.com", eventName="CreateAccessKey",
                      responseElements=None, awsRegion="ca-central-1")
        rows = build_features([change, login("b", "10:02:00")])
        self.assertEqual(rows.loc[0, "iam_change_count"], 1)
        self.assertEqual(rows.loc[0, "unique_action_count"], 2)
        self.assertEqual(rows.loc[0, "unique_region_count"], 2)
        self.assertEqual(rows.loc[0, "failed_login_count"], 1)

    def test_duplicate_ids_rejected(self):
        event = login("a", "10:00:00")
        with self.assertRaises(ValueError):
            build_features([event, event])

    def test_no_label_columns(self):
        example = login("a", "10:00:00")
        example.update(suspicious=1, scenario="demo", expected_rule="DET-001")
        rows = build_features([example])
        self.assertEqual(list(rows.columns), KEYS + FEATURE_COLUMNS)
        self.assertTrue({"suspicious", "scenario", "expected_rule"}.isdisjoint(rows.columns))


if __name__ == "__main__":
    unittest.main()