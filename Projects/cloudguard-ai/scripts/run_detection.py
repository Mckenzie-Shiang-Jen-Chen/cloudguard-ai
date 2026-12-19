
from cloudguard.ingestion import load_cloudtrail_logs
from cloudguard.detection import detect_stop_logging


def main():

    # Load sample CloudTrail events
    path = "data/samples/cloudtrail_sample.json"
    events = load_cloudtrail_logs(path)

    print(f"Loaded {len(events)} CloudTrail events.")

    # Analyze events for suspicious activity
    alerts = detect_stop_logging(events)

    print(f"Security alerts detected: {len(alerts)}")

    for alert in alerts:
        print("-" * 45)
        print(f"Rule: {alert['rule_id']}")
        print(f"Severity: {alert['severity']}")
        print(f"Event: {alert['event_name']}")
        print(f"User: {alert['principal']}")
        print(f"IP: {alert['source_ip']}")
        print(f"Reason: {alert['description']}")


if __name__ == "__main__":
    main()

