import sqlite3
from parser import parse_file
from detector import detect_brute_force

DB_PATH = "data/ids.db"


def get_connection():
    return sqlite3.connect(DB_PATH)


def init_db():
    """Dono tables banata hai (agar pehle se nahi hain)."""
    conn = get_connection()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            host TEXT,
            username TEXT,
            ip TEXT,
            port INTEGER,
            status TEXT
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            type TEXT,
            ip TEXT,
            failed_attempts INTEGER,
            first_seen TEXT
        )
    """)
    conn.commit()
    conn.close()


def clear_all():
    """Dono tables ka purana data hata deta hai (testing ke liye)."""
    conn = get_connection()
    conn.execute("DELETE FROM events")
    conn.execute("DELETE FROM alerts")
    conn.commit()
    conn.close()


def save_events(events):
    conn = get_connection()
    conn.executemany(
        "INSERT INTO events (timestamp, host, username, ip, port, status) "
        "VALUES (:timestamp, :host, :username, :ip, :port, :status)",
        events,
    )
    conn.commit()
    conn.close()


def save_alerts(alerts):
    conn = get_connection()
    conn.executemany(
        "INSERT INTO alerts (type, ip, failed_attempts, first_seen) "
        "VALUES (:type, :ip, :failed_attempts, :first_seen)",
        alerts,
    )
    conn.commit()
    conn.close()


def get_alerts():
    conn = get_connection()
    rows = conn.execute("SELECT type, ip, failed_attempts, first_seen FROM alerts").fetchall()
    conn.close()
    return rows


# Sirf test ke liye
if __name__ == "__main__":
    init_db()
    clear_all()

    events = parse_file("data/sample_auth.log")
    save_events(events)

    alerts = detect_brute_force(events)
    save_alerts(alerts)

    print(f"Events saved: {len(events)}")
    print(f"Alerts saved: {len(alerts)}")
    for row in get_alerts():
        print("DB ALERT:", row)