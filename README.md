# 🛡️ Log Analyzer + Intrusion Detection Dashboard

![Tests](https://github.com/miturepoo/log-analyzer-ids/actions/workflows/tests.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12+-blue)

A mini **SOC (Security Operations Center)** tool built with Python. It reads server authentication logs, detects suspicious activity such as brute-force attacks, raises alerts, and shows everything on an interactive dashboard.
## Dashboard preview

![Dashboard](docs/dashboard.png)
## How it works

```
Logs → Parser → Detection → Database → Alerts → Dashboard
```

| Stage | File | What it does |
|---|---|---|
| Parser | `src/parser.py` | Converts raw SSH log lines into structured data using regex |
| Detection | `src/detector.py` | Applies detection rules and creates alerts |
| Database | `src/database.py` | Stores events and alerts in SQLite |
| Alerts | `src/alerts.py` | Prints alerts and writes them to `data/alerts.log` |
| Pipeline | `main.py` | Runs the whole flow with one command |
| Dashboard | `dashboard/app.py` | Streamlit dashboard with metrics, tables and charts |

## Detection rules

| Rule | Logic | Why it matters |
|---|---|---|
| **Brute Force** | 5 or more failed logins from the same IP within 60 seconds | Automated password guessing |
| **Successful Login After Failures** | A successful login from an IP that had 5 or more failures in the previous 30 minutes | The attacker may have guessed the password (possible compromise) |

Thresholds and time windows are constants at the top of `src/detector.py`, so they are easy to tune.

## Tech stack

- Python 3
- SQLite (built-in `sqlite3`)
- Streamlit and pandas (dashboard)
- pytest (tests)
- GitHub Actions (CI)

## Project structure

```
log-analyzer-ids/
├── .github/workflows/tests.yml   # CI: runs tests on every push
├── dashboard/app.py              # Streamlit dashboard
├── data/sample_auth.log          # Sample (fake) SSH auth log
├── src/
│   ├── parser.py
│   ├── detector.py
│   ├── database.py
│   └── alerts.py
├── tests/test_detector.py
├── main.py                       # Runs the full pipeline
└── requirements.txt
```

## Getting started

```bash
# 1. Clone the repository
git clone https://github.com/miturepoo/log-analyzer-ids.git
cd log-analyzer-ids

# 2. Create and activate a virtual environment
python -m venv venv
venv\Scripts\activate          # Windows
# source venv/bin/activate     # macOS / Linux

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the pipeline (parse → detect → save → alert)
python main.py

# 5. Start the dashboard
streamlit run dashboard/app.py
```

Then open http://localhost:8501 in your browser.

## Running the tests

```bash
pytest -v
```

The tests check both directions: attacks must raise alerts, and normal activity must not.

## Sample data

`data/sample_auth.log` is a **fake** log that simulates a brute-force attack from `192.168.1.50` followed by a successful login, plus some normal user logins. No real server data is included.

## Ideas for future improvements

- Detect many different usernames from one IP (user enumeration)
- Detect root login attempts and logins at odd hours
- Send alerts by email or Telegram
- Read logs live (tail mode) instead of a fixed file
- Deploy the dashboard online

## Disclaimer

This is an educational project. Do not use it as the only security control for a real production system.