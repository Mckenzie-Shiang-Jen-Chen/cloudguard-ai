"""
The function work in four stages:
1. Receives a list of CLoudTrail events
2. Looks for event from cloudtrail.amazonaws.com with the operation StopLogging
3. Checks whether an API error was recorded
4. Creates a critical security alert for matching events without a recorded error

"""

def detect_stop_logging(events):
    alerts = []
    for event in events:
        if event.get("eventSource") != "cloudtrail.amazonaws.com": # only check cloudtrail events
            continue
        if event.get("eventName") != "StopLogging": # check for stoplogging
            continue
        if event.get("errorCode"): # ignore recorded API error
            continue
        identity = event.get("userIdentity") or {}
        alert = {
            "rule_id": "DET-003",
            "severity": "Critical",
            "event_id": event.get("eventID", "Unknown"),
            "event_name": "StopLogging",
            "principal": (
                identity.get("userName")
                or identity.get("arn")
                or "Unknown"
            ),
            "source_ip": event.get("sourceIPAddress", "Unknown"),
            "event_time": event.get("eventTime", "Unknown"),
            "description": ("CloudTrail StopLogging was recorded"
                            "without an API error. Investigate whether security logging was disabled")
                
        }
        alerts.append(alert)
    return alerts