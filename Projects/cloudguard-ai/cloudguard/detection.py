"""
The function work in four stages:
1. Receives a list of CLoudTrail events
2. Looks for event from cloudtrail.amazonaws.com with the operation StopLogging
3. Checks whether an API error was recorded
4. Creates a critical security alert for matching events without a recorded error

"""
# source .venv/bin/activate     
from collections import defaultdict, deque
from datetime import datetime, timedelta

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
            "description": ("CloudTrail StopLogging was recorded "
                            "without an API error. Investigate whether security logging was disabled")
                
        }
        alerts.append(alert)
    return alerts

def detect_failed_login_bursts(events, threshold=5, window_minutes=10):
    # detect repeated failed AWS console login from one IP
    failed_by_ip = defaultdict(list) # collect failed logins
    for event in events:
        if event.get("eventSource") != "signin.amazonaws.com":
            continue
        if event.get("eventName") != "ConsoleLogin":
            continue

        response = event.get("responseElements") or {}

        if not isinstance(response, dict):
            continue
        if response.get("ConsoleLogin") != "Failure":
            continue
        ip = event.get("sourceIPAddress")
        time_string = event.get("eventTime")

        if not ip or not isinstance(time_string, str):
            continue
        try:
            timestamp = datetime.fromisoformat(time_string.replace("Z", "+00:00"))
        except ValueError:
            continue

        if timestamp.tzinfo is None:
            continue

        failed_by_ip[ip].append((timestamp, event))
    alerts = []
    for ip, records in failed_by_ip.items(): # look for login bursts from each IP
        records.sort(key=lambda item: item[0])
        window = deque()
        for timestamp, event in records:
            while(
                window and timestamp - window[0][0] > timedelta(minutes=window_minutes)   
            ):
                window.popleft()
            window.append((timestamp, event))
            if len(window) >= threshold:
                alerts.append({
                    "rule_id": "DET-001",
                    "severity": "Medium",
                    "source_ip": ip,
                    "event_name": "ConsoleLogin",
                    "event_time": event["eventTime"],
                    "event_ids": [record.get("eventID")
                                  for _, record in window],
                    "description": (
                        f"{len(window)} failed console logins "
                        f"from {ip} within {window_minutes} minutes."
                    )
                })
                break
    return alerts

def detect_root_login_without_mfa(events):
    # detect successful AWS root logins without MFA
    alerts = []
    for event in events: # check the AWS sign-in service
        if event.get("eventSource") != "signin.amazonaws.com":
            continue
        if event.get("eventName") != "ConsoleLogin": # check for console login activity
            continue
        if event.get("errorCode"):
            continue

        # extract nested cloudtrail info
        identity = event.get("userIdentity")
        response = event.get("responseElements")
        extra = event.get("additionalEventData")

        # check whether login is root
        if not isinstance(identity, dict) or identity.get("type") != "Root":
            continue
        if not isinstance(response, dict) or response.get("ConsoleLogin") != "Success": # check whether login is successful
            continue
        if not isinstance(extra, dict) or extra.get("MFAUsed") != "No":
            continue

        # Generate security alert
        alerts.append({
            "rule_id": "DET-002",
            "severity": "High",
            "event_id": event.get("eventID"),
            "event_name": "ConsoleLogin",
            "principal": identity.get("arn") or "Root",
            "source_ip": event.get("sourceIPAddress", "Unknown"),
            "event_time": event.get("eventTime"),
            "description": "AWS root user signed in without MFA"
        })
    return alerts

def detect_admin_policy_attachment(events):
    # detect administrator access attachments to IAM users 
    alerts = []
    admin_arn = "arn:aws:iam::aws:policy/AdministratorAccess" # identifies an AWS resource
    for event in events:
        if event.get("eventSource") != "iam.amazonaws.com": # check whether events came from IAM
            continue
        if event.get("eventName") != "AttachUserPolicy": # check for policy attachment
            continue
        if event.get("errorCode") or event.get("errorMessage"): # ignore operations with recorded errors
            continue
        parameters = event.get("requestParameters") # contain information about what was requested
        if not isinstance(parameters, dict) or parameters.get("policyArn") != admin_arn:
            continue # verify that administrator access was requested
        identity = event.get("userIdentity") # identify who performed the operation
        if not isinstance(identity, dict):
            identity = {}
        target = parameters.get("userName") or "Unknown" # identify who received the priviliges
        alerts.append({
            "rule_id": "DET-004",
            "severity": "High",
            "event_id": event.get("eventID"),
            "event_name": "AttachUserPolicy",
            "principal": (
                identity.get("userName")
                or identity.get("arn") or "Unknown"
            ),
            "target_user": target,
            "source_ip": event.get("sourceIPAddress", "Unknown"),
            "event_time": event.get("eventTime"),
            "description": (
                f"AdministratorAccess attachment recorded "
                f"for {target}. Verify approval"
            )
        })
    return alerts

def detect_root_access_key_creation(events):
    # detect access key creation request made by root
    alerts = []
    for event in events:
        if event.get("eventSource") != "iam.amazonaws.com":
            continue # check whether events came from aws
        if event.get("eventName") != "CreateAccessKey":
            continue # check access key creation
        if event.get("errorCode") or event.get("errorMessage"):
            continue
        identity = event.get("userIdentity")
        if not isinstance(identity, dict) or identity.get("type") != "Root":
            continue
        parameters = event.get("requestParameters")
        if isinstance(parameters, dict): # prevent detection engine crash
            target = parameters.get("userName")
        else:
            target = None
        alerts.append({
            "rule_id": "DET-005",
            "severity": "High",
            "event_id": event.get("eventID"),
            "event_name": "CreateAccessKey",
            "principal": identity.get("arn") or "Root",
            "target_user": target or "Unspecified",
            "source_ip": event.get("sourceIPAddress", "Unknown"),
            "event_time": event.get("eventTime"),
            "description": ("Root called CreateAccessKey with no recorded error")
        })
    return alerts