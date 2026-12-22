import os
import sys

# src folder ko path me jodo, taaki saare modules import ho sakein
sys.path.append(os.path.join(os.path.dirname(__file__), "src"))

from parser import parse_file
from detector import detect_brute_force, detect_success_after_failures
from database import init_db, clear_all, save_events, save_alerts
from alerts import send_alerts

LOG_FILE = "data/sample_auth.log"


def run_pipeline(log_file=LOG_FILE):
    # 1. Database ready karo (purana data saaf)
    init_db()
    clear_all()

    # 2. Logs padho aur parse karo
    events = parse_file(log_file)
    print(f"[1/4] Parsed {len(events)} events")

    # 3. Suspicious activity dhundo (dono rules chalao)
    alerts = detect_brute_force(events)
    alerts += detect_success_after_failures(events)
    print(f"[2/4] Detected {len(alerts)} alert(s)")

    # 4. Database me save karo
    save_events(events)
    save_alerts(alerts)
    print("[3/4] Saved to database")

    # 5. Alerts bhejo
    print("[4/4] Sending alerts...")
    send_alerts(alerts)


if __name__ == "__main__":
    run_pipeline()