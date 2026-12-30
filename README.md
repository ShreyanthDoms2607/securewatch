# SecureWatch — Login Intrusion Detection System

SecureWatch is a full-stack **Login Intrusion Detection System (IDS)** and **SOC Monitoring Dashboard** built with Python (Flask), SQLite, HTML, CSS, and JavaScript. It protects user authentication with salted `scrypt` password hashing, tracks behavioral risk across login attempts, flags suspicious IP addresses, alerts administrators in real time, and lets SOC analysts triage threats from a dark enterprise dashboard.

---

## Features

- **User Registration & Login**: Enforced password complexity rules, salted `scrypt` hashing via Werkzeug, CSRF token validation, `HttpOnly` + `SameSite=Lax` sessions, and hardened HTTP headers.
- **Brute-Force Detection**: Detects repeated failed login attempts from the same IP within a rolling window (default: **5 failures in 10 minutes**) and raises a `CRITICAL` alert.
- **Password Spraying / Credential Stuffing Defense**: Flags single IPs failing authentication against **3+ distinct usernames** within 15 minutes.
- **Automatic Account Lockout**: Temporarily locks accounts for **15 minutes** after 5 consecutive failed password attempts (auto-expires or can be unlocked manually by an admin).
- **IP Reputation & Blocklist**: Calculates rolling risk scores (`0–100`) per IP, classifies addresses (`TRUSTED`, `MONITORED`, `SUSPICIOUS`, `BLOCKED`), and provides one-click **Block / Unblock / Trust** actions.
- **SOC Admin Dashboard**:
  - Live KPI cards and 24-hour stacked authentication telemetry chart (Canvas)
  - Composite Threat Posture gauge & alert taxonomy breakdown
  - Alert triage workflow (`OPEN` → `ACKNOWLEDGED` → `RESOLVED`)
  - Searchable/filterable login audit log with **CSV export**
  - Built-in **Safe Attack Simulator** (using RFC 5737 test IPs) to demo brute-force bursts, password spraying, and blocked IP probes safely.

---

## Project Structure

```text
securewatch/
├── app.py                # Flask routes, auth guards, CSRF protection & SOC REST APIs
├── database.py           # SQLite schema, connection helpers & initial demo seeding
├── security.py           # Password hashing, risk scoring, IDS rules & attack simulator
├── requirements.txt      # Python dependencies
├── README.md             # Project documentation
├── templates/
│   ├── base.html         # Shared layout, topbar & flash notifications
│   ├── login.html        # Authentication page with demo quick-fill
│   ├── register.html     # Account registration with password strength meter
│   ├── dashboard.html    # Personal security activity view for standard users
│   └── admin.html        # Full Dark SOC command dashboard
└── static/
    ├── css/
    │   └── style.css     # Dark SOC + subtle glassmorphism stylesheet
    └── js/
        ├── auth.js       # Password toggle, demo fill & live strength meter
        └── admin.js      # Live polling, Canvas chart, filters & triage actions
```

---

## Quick Start

1. **Create a virtual environment and install dependencies**
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate   # On Windows: .venv\Scripts\activate
   pip install -r requirements.txt
   ```

2. **Run SecureWatch**
   ```bash
   python3 app.py
   ```
   Open `http://127.0.0.1:5000` in your browser. The SQLite database (`securewatch.db`) is automatically initialized and seeded with realistic 24-hour demo telemetry on first launch.

---

## Demo Credentials

| Role | Username | Password |
| :--- | :--- | :--- |
| **SOC Admin** | `admin` | `Admin@Secure2026!` |
| **Standard User** | `alex.rivera` | `User@Demo2026!` |
| **Standard User** | `priya.nair` | `User@Demo2026!` |

---

## Detection Thresholds (`security.py`)

| Rule | Threshold | Action |
| :--- | :--- | :--- |
| Brute-Force | `5` failed logins / IP in `10` min | `CRITICAL` alert + marks IP `SUSPICIOUS` |
| Password Spraying | `3` distinct usernames / IP in `15` min | `HIGH`/`CRITICAL` alert + flags `CREDENTIAL_STUFFING` |
| Rapid-Fire Burst | `3` attempts / IP in `15` sec | Adds risk score + `RAPID_FIRE` flag |
| Account Lockout | `5` consecutive fails / account | Locks account for `15` min + `HIGH` alert |
| Automated Agent | Script/scanner `User-Agent` | Adds risk score + `AUTOMATED_UA` flag |

---

## Security Notes

- In production, always set a strong `SECRET_KEY` environment variable and run behind a reverse proxy (e.g. Nginx/Gunicorn) with HTTPS enabled (`SESSION_COOKIE_SECURE = True`).
- All SQL queries use parameterized placeholders (`?`) to prevent SQL injection, and Jinja2/DOM escaping prevents XSS.
