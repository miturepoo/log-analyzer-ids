from datetime import datetime, timedelta
from parser import parse_file

# Rule ki settings (baad me badalna ho to yahin se badlo)
FAILED_THRESHOLD = 5      # itne failed logins ya usse zyada
TIME_WINDOW_SECONDS = 60  # itne seconds ke andar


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


# Sirf test ke liye
if __name__ == "__main__":
    events = parse_file("data/sample_auth.log")
    for alert in detect_brute_force(events):
        print("ALERT:", alert)