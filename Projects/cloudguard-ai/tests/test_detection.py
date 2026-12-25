
from cloudguard.detection import detect_stop_logging
from cloudguard.detection import detect_failed_login_bursts
from cloudguard.detection import detect_root_login_without_mfa
from cloudguard.detection import detect_admin_policy_attachment
from cloudguard.detection import detect_root_access_key_creation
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

def make_failed_login(event_id, minute):
    """Create a synthetic failed login event."""

    return {
        "eventID": event_id,
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "eventTime": f"2026-10-26T10:{minute:02d}:00Z",
        "sourceIPAddress": "192.0.2.10",
        "responseElements": {
            "ConsoleLogin": "Failure"
        }
    }


def test_failed_login_burst():
    events = [
        make_failed_login(f"test-{i}", i)
        for i in range(5)
    ]

    alerts = detect_failed_login_bursts(events)

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "DET-001"
    assert alerts[0]["severity"] == "Medium"
    assert len(alerts[0]["event_ids"]) == 5


def test_insufficient_failed_logins():
    events = [
        make_failed_login(f"test-{i}", i)
        for i in range(3)
    ]

    alerts = detect_failed_login_bursts(events)

    assert len(alerts) == 0


def test_failed_logins_outside_time_window():
    events = [
        make_failed_login(f"test-{i}", i * 5)
        for i in range(5)
    ]

    alerts = detect_failed_login_bursts(events)

    assert len(alerts) == 0

def test_root_login_without_mfa():
    """Detect a successful root login without MFA."""

    event = {
        "eventID": "root-001",
        "eventSource": "signin.amazonaws.com",
        "eventName": "ConsoleLogin",
        "userIdentity": {
            "type": "Root"
        },
        "responseElements": {
            "ConsoleLogin": "Success"
        },
        "additionalEventData": {
            "MFAUsed": "No"
        }
    }

    alerts = detect_root_login_without_mfa([event])

    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "DET-002"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["event_id"] == "root-001"

    # Verify that unrelated scenarios do not trigger alerts
    for change in [
        {"additionalEventData": {"MFAUsed": "Yes"}},
        {"additionalEventData": {}},
        {"responseElements": {"ConsoleLogin": "Failure"}},
        {"userIdentity": {"type": "IAMUser"}}
    ]:
        modified_event = {**event, **change}

        assert detect_root_login_without_mfa([modified_event]) == []

def test_admin_policy_attachment():
    """Test administrator policy attachment detection."""

    event = {
        "eventID": "admin-001",
        "eventSource": "iam.amazonaws.com",
        "eventName": "AttachUserPolicy",
        "userIdentity": {
            "userName": "demo-admin"
        },
        "requestParameters": {
            "userName": "demo-user",
            "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
        }
    }

    # Scenario 2: Failed permission change
    denied = {
        **event,
        "eventID": "admin-002",
        "errorCode": "AccessDenied"
    }

    # Scenario 3: Read-only policy attachment
    read_only = {
        **event,
        "eventID": "admin-003",
        "requestParameters": {
            "userName": "demo-user",
            "policyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"
        }
    }

    # Scenario 4: Missing request parameters
    missing = {
        **event,
        "eventID": "admin-004",
        "requestParameters": None
    }

    alerts = detect_admin_policy_attachment(
        [denied, event, read_only, missing]
    )

    assert len(alerts) == 1
    assert alerts[0]["event_id"] == "admin-001"
    assert alerts[0]["rule_id"] == "DET-004"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["principal"] == "demo-admin"
    assert alerts[0]["target_user"] == "demo-user"

def test_root_access_key_creation():
    """Test access key creation performed by root."""

    # Scenario 1: Root creates an access key
    root = {
        "eventID": "key-001",
        "eventSource": "iam.amazonaws.com",
        "eventName": "CreateAccessKey",
        "userIdentity": {
            "type": "Root"
        },
        "requestParameters": {
            "userName": "demo-user"
        }
    }

    # Scenario 2: Access denied
    denied = {
        **root,
        "eventID": "key-002",
        "errorCode": "AccessDenied"
    }

    # Scenario 3: Regular IAM user
    iam = {
        **root,
        "eventID": "key-003",
        "userIdentity": {
            "type": "IAMUser"
        }
    }

    # Scenario 4: Root request without a named recipient
    unnamed = {
        **root,
        "eventID": "key-004",
        "requestParameters": None
    }

    alerts = detect_root_access_key_creation(
        [denied, root, iam, unnamed]
    )

    assert [a["event_id"] for a in alerts] == [
        "key-001", "key-004"
    ]

    assert alerts[0]["rule_id"] == "DET-005"
    assert alerts[0]["severity"] == "High"
    assert alerts[0]["principal"] == "Root"
    assert alerts[0]["target_user"] == "demo-user"
    assert alerts[1]["target_user"] == "Unspecified"