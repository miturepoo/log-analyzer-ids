from datetime import datetime, timedelta
from parser import parse_file

# Rule 1 ki settings (Brute Force)
FAILED_THRESHOLD = 5      # itne failed logins ya usse zyada
TIME_WINDOW_SECONDS = 60  # itne seconds ke andar

# Rule 2 ki settings (Success after failures)
SUCCESS_AFTER_FAILS_THRESHOLD = 5   # itne failed logins ke baad
SUCCESS_WINDOW_SECONDS = 1800       # 30 minute ke andar


def to_datetime(timestamp):
    """'Dec 21 10:15:32' ko datetime object me badalta hai (saal 2026 maan ke)."""
    return datetime.strptime(f"2026 {timestamp}", "%Y %b %d %H:%M:%S")


def detect_brute_force(events):
    """Brute-force attacks dhundhta hai. Alerts ki list deta hai."""
    # Step 1: har IP ke failed login ka time alag alag jama karo
    failed_by_ip = {}
    for e in events:
        if e["status"] == "Failed":
            failed_by_ip.setdefault(e["ip"], []).append(to_datetime(e["timestamp"]))

    # Step 2: har IP ke liye check karo ki window ke andar threshold cross hua ya nahi
    alerts = []
    window = timedelta(seconds=TIME_WINDOW_SECONDS)
    for ip, times in failed_by_ip.items():
        times.sort()
        for i in range(len(times)):
            # i se shuru hoke window ke andar kitne failed logins hain
            count = sum(1 for t in times[i:] if t - times[i] <= window)
            if count >= FAILED_THRESHOLD:
                alerts.append({
                    "type": "Brute Force",
                    "ip": ip,
                    "failed_attempts": count,
                    "first_seen": times[i].strftime("%Y-%m-%d %H:%M:%S"),
                })
                break  # ek IP ka ek hi alert kaafi hai

    return alerts


def detect_success_after_failures(events):
    """Bahut failed logins ke baad successful login (compromise) dhundhta hai."""
    alerts = []
    window = timedelta(seconds=SUCCESS_WINDOW_SECONDS)
    recent_failures = {}

    # Events ko time ke hisaab se chalao
    for e in sorted(events, key=lambda x: to_datetime(x["timestamp"])):
        t = to_datetime(e["timestamp"])
        ip = e["ip"]

        if e["status"] == "Failed":
            recent_failures.setdefault(ip, []).append(t)
        else:  # Accepted
            count = sum(1 for ft in recent_failures.get(ip, []) if t - ft <= window)
            if count >= SUCCESS_AFTER_FAILS_THRESHOLD:
                alerts.append({
                    "type": "Successful Login After Failures",
                    "ip": ip,
                    "failed_attempts": count,
                    "first_seen": t.strftime("%Y-%m-%d %H:%M:%S"),
                })
            recent_failures[ip] = []   # success ke baad counter reset

    return alerts


# Sirf test ke liye
if __name__ == "__main__":
    events = parse_file("data/sample_auth.log")
    for alert in detect_brute_force(events):
        print("ALERT:", alert)
    for alert in detect_success_after_failures(events):
        print("ALERT:", alert)