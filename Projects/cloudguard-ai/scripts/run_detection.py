
from cloudguard.ingestion import load_cloudtrail_logs
from cloudguard.detection import (
    detect_stop_logging,
    detect_failed_login_bursts,
    detect_root_login_without_mfa,
    detect_admin_policy_attachment,
    detect_root_access_key_creation
)

def main():

    # Load sample CloudTrail events
    path = "data/samples/cloudtrail_sample.json"
    events = load_cloudtrail_logs(path)

    print(f"Loaded {len(events)} CloudTrail events.")

    # Analyze events for suspicious activity
    alerts = []

    alerts.extend(detect_stop_logging(events))
    alerts.extend(detect_failed_login_bursts(events))
    alerts.extend(detect_root_login_without_mfa(events))
    alerts.extend(detect_admin_policy_attachment(events))
    alerts.extend(detect_root_access_key_creation(events))

    print(f"Security alerts detected: {len(alerts)}")

    for alert in alerts:
        print("-" * 45)
        print(f"Rule: {alert['rule_id']}")
        print(f"Severity: {alert['severity']}")
        print(f"Event: {alert['event_name']}")
        print(f"User: {alert.get('principal', 'Unknown')}")
        print(f"IP: {alert['source_ip']}")
        print(f"Reason: {alert['description']}")
        if "target_user" in alert:
            print(f"Target User: {alert['target_user']}")


if __name__ == "__main__":
    main()

