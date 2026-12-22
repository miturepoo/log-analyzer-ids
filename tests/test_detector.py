import os
import sys

# src folder ko path me jodo, taaki detector import ho sake
sys.path.append(os.path.join(os.path.dirname(__file__), "..", "src"))

from detector import detect_brute_force, detect_success_after_failures


def make_event(timestamp, status, ip="1.1.1.1", username="root"):
    """Test ke liye ek nakli event banata hai."""
    return {
        "timestamp": timestamp,
        "host": "server",
        "pid": "1",
        "status": status,
        "username": username,
        "ip": ip,
        "port": "22",
    }


# ---------- Rule 1: Brute Force ----------

def test_brute_force_detected():
    # 5 failed logins 4 second ke andar -> alert aana chahiye
    events = [make_event(f"Dec 21 10:00:0{i}", "Failed") for i in range(5)]
    alerts = detect_brute_force(events)
    assert len(alerts) == 1
    assert alerts[0]["type"] == "Brute Force"
    assert alerts[0]["ip"] == "1.1.1.1"


def test_no_alert_for_few_failures():
    # sirf 4 failed logins -> alert nahi aana chahiye
    events = [make_event(f"Dec 21 10:00:0{i}", "Failed") for i in range(4)]
    assert detect_brute_force(events) == []


def test_no_alert_for_slow_failures():
    # 5 failed logins, lekin har 30 second pe (60 sec window me sirf 3) -> alert nahi
    times = ["10:00:00", "10:00:30", "10:01:00", "10:01:30", "10:02:00"]
    events = [make_event(f"Dec 21 {t}", "Failed") for t in times]
    assert detect_brute_force(events) == []


# ---------- Rule 2: Success after failures ----------

def test_success_after_failures_detected():
    # 5 failures ke baad 10 minute me success -> alert aana chahiye
    events = [make_event(f"Dec 21 10:00:0{i}", "Failed") for i in range(5)]
    events.append(make_event("Dec 21 10:10:00", "Accepted"))
    alerts = detect_success_after_failures(events)
    assert len(alerts) == 1
    assert alerts[0]["type"] == "Successful Login After Failures"


def test_normal_login_no_alert():
    # 2 galtiyan ke baad success (normal user) -> alert nahi aana chahiye
    events = [
        make_event("Dec 21 10:00:00", "Failed"),
        make_event("Dec 21 10:00:05", "Failed"),
        make_event("Dec 21 10:00:10", "Accepted"),
    ]
    assert detect_success_after_failures(events) == []


def test_success_too_late_no_alert():
    # 5 failures, lekin success 1 ghante baad (30 min window ke bahar) -> alert nahi
    events = [make_event(f"Dec 21 10:00:0{i}", "Failed") for i in range(5)]
    events.append(make_event("Dec 21 11:00:00", "Accepted"))
    assert detect_success_after_failures(events) == []