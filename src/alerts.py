from datetime import datetime

from parser import parse_file
from detector import detect_brute_force

ALERT_LOG = "data/alerts.log"


def format_alert(alert):
    """Alert dictionary ko padhne layak ek line me badalta hai."""
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    return (
        f"[{now}] {alert['type']} | IP: {alert['ip']} | "
        f"Failed attempts: {alert['failed_attempts']} | "
        f"First seen: {alert['first_seen']}"
    )


def send_alert(alert):
    """Ek alert ko screen pe dikhata hai aur file me likhta hai."""
    message = format_alert(alert)
    print("ALERT:", message)
    with open(ALERT_LOG, "a", encoding="utf-8") as f:   # "a" = append mode
        f.write(message + "\n")


def send_alerts(alerts):
    for alert in alerts:
        send_alert(alert)


# Sirf test ke liye
if __name__ == "__main__":
    events = parse_file("data/sample_auth.log")
    alerts = detect_brute_force(events)
    send_alerts(alerts)