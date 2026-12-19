
from cloudguard.detection import detect_stop_logging


def test_detect_stop_logging():
    event = {
        "eventID": "test-001",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "userIdentity": {
            "userName": "admin"
        }
    }

    alerts = detect_stop_logging([event])

    assert len(alerts) == 1
    assert alerts[0]["severity"] == "Critical"
    assert alerts[0]["rule_id"] == "DET-003"


def test_ignore_failed_stop_logging():
    event = {
        "eventID": "test-002",
        "eventSource": "cloudtrail.amazonaws.com",
        "eventName": "StopLogging",
        "errorCode": "AccessDenied"
    }

    alerts = detect_stop_logging([event])

    assert len(alerts) == 0


def test_ignore_unrelated_event():
    event = {
        "eventID": "test-003",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin"
    }

    alerts = detect_stop_logging([event])

    assert len(alerts) == 0
