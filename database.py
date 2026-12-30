"""SQLite database initialization, helpers, and realistic demo seeding for SecureWatch."""

import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from werkzeug.security import generate_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("SECUREWATCH_DB", os.path.join(BASE_DIR, "securewatch.db"))


def utc_now() -> datetime:
    """Return timezone-aware current UTC datetime."""
    return datetime.now(timezone.utc)


def iso_ts(dt: datetime | None = None) -> str:
    """Format a UTC datetime as a compact ISO-8601 string."""
    target = dt if dt is not None else utc_now()
    return target.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_connection() -> sqlite3.Connection:
    """Open a SQLite connection with Row factory and foreign keys enabled."""
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA journal_mode = WAL;")
    return conn


def init_db() -> None:
    """Create all SecureWatch tables and indexes if they do not exist."""
    conn = get_connection()
    try:
        conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL DEFAULT 'user' CHECK(role IN ('user', 'admin')),
                is_locked INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT,
                failed_streak INTEGER NOT NULL DEFAULT 0,
                last_login_at TEXT,
                last_login_ip TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS login_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL,
                user_id INTEGER,
                ip_address TEXT NOT NULL,
                user_agent TEXT,
                status TEXT NOT NULL CHECK(status IN ('SUCCESS', 'FAILED', 'BLOCKED', 'LOCKED')),
                failure_reason TEXT,
                risk_score INTEGER NOT NULL DEFAULT 0,
                anomaly_flags TEXT NOT NULL DEFAULT '[]',
                created_at TEXT NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL
            );

            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                alert_type TEXT NOT NULL,
                severity TEXT NOT NULL CHECK(severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
                ip_address TEXT,
                username TEXT,
                risk_score INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'OPEN' CHECK(status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ip_reputation (
                ip_address TEXT PRIMARY KEY,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                success_attempts INTEGER NOT NULL DEFAULT 0,
                risk_score INTEGER NOT NULL DEFAULT 0,
                status TEXT NOT NULL DEFAULT 'TRUSTED' CHECK(status IN ('TRUSTED', 'MONITORED', 'SUSPICIOUS', 'BLOCKED')),
                reason TEXT,
                blocked_at TEXT,
                first_seen_at TEXT NOT NULL,
                last_seen_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_logs_created_at ON login_logs(created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_ip_time ON login_logs(ip_address, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_logs_user_time ON login_logs(username, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_alerts_status_time ON alerts(status, created_at DESC);
            """
        )
        conn.commit()
    finally:
        conn.close()


def seed_demo_data() -> None:
    """Populate realistic initial accounts and 24h telemetry on first run."""
    conn = get_connection()
    try:
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count > 0:
            return

        now = utc_now()

        # Demo accounts using strong password hashing (Werkzeug scrypt)
        demo_users = [
            ("admin", "soc-admin@securewatch.local", "Admin@Secure2026!", "admin", now - timedelta(days=45), "10.24.8.14"),
            ("alex.rivera", "alex.rivera@securewatch.local", "User@Demo2026!", "user", now - timedelta(days=30), "10.24.8.42"),
            ("priya.nair", "priya.nair@securewatch.local", "User@Demo2026!", "user", now - timedelta(days=22), "10.24.12.19"),
            ("marcus.chen", "marcus.chen@securewatch.local", "User@Demo2026!", "user", now - timedelta(days=18), "10.24.8.77"),
            ("elena.ross", "elena.ross@securewatch.local", "User@Demo2026!", "user", now - timedelta(days=12), "10.24.15.3"),
        ]

        user_ids: dict[str, int] = {}
        for username, email, raw_pw, role, created, last_ip in demo_users:
            cur = conn.execute(
                """
                INSERT INTO users (username, email, password_hash, role, last_login_at, last_login_ip, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    username,
                    email,
                    generate_password_hash(raw_pw, method="scrypt"),
                    role,
                    iso_ts(now - timedelta(hours=2)),
                    last_ip,
                    iso_ts(created),
                ),
            )
            user_ids[username] = cur.lastrowid

        # Seed IP reputation records (using RFC 5737 documentation IPs for simulated threats)
        ip_records = [
            ("10.24.8.14", 0, 14, 5, "TRUSTED", "Internal SOC workstation", None, now - timedelta(days=30), now - timedelta(minutes=25)),
            ("10.24.8.42", 1, 9, 10, "TRUSTED", "Corporate office subnet", None, now - timedelta(days=18), now - timedelta(hours=1)),
            ("10.24.12.19", 0, 7, 5, "TRUSTED", "Engineering VPN gateway", None, now - timedelta(days=14), now - timedelta(hours=3)),
            ("203.0.113.45", 8, 0, 88, "SUSPICIOUS", "Brute-force bursts targeting admin account", None, now - timedelta(hours=6), now - timedelta(minutes=18)),
            ("198.51.100.88", 6, 0, 74, "SUSPICIOUS", "Password spraying across 4 distinct usernames", None, now - timedelta(hours=11), now - timedelta(hours=2)),
            ("192.0.2.99", 11, 0, 96, "BLOCKED", "Auto-blocked after repeated credential stuffing", iso_ts(now - timedelta(hours=4)), now - timedelta(hours=18), now - timedelta(minutes=42)),
        ]
        conn.executemany(
            """
            INSERT INTO ip_reputation (
                ip_address, failed_attempts, success_attempts, risk_score,
                status, reason, blocked_at, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (ip, fail, succ, risk, status, reason, blocked, iso_ts(first), iso_ts(last))
                for ip, fail, succ, risk, status, reason, blocked, first, last in ip_records
            ],
        )

        # Seed realistic 24h login event timeline
        sample_logs = [
            # (minutes_ago, username, ip, ua, status, reason, risk, flags)
            (1320, "alex.rivera", "10.24.8.42", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0", "SUCCESS", None, 4, []),
            (1260, "priya.nair", "10.24.12.19", "Mozilla/5.0 (Windows NT 10.0) Firefox/134.0", "SUCCESS", None, 5, []),
            (1080, "admin", "192.0.2.99", "python-requests/2.32.3", "FAILED", "Invalid password", 48, ["AUTOMATED_UA"]),
            (1078, "root", "192.0.2.99", "python-requests/2.32.3", "FAILED", "Unknown account", 62, ["AUTOMATED_UA", "UNKNOWN_USER"]),
            (1076, "elena.ross", "192.0.2.99", "python-requests/2.32.3", "FAILED", "Invalid password", 76, ["AUTOMATED_UA", "RAPID_FIRE"]),
            (1074, "marcus.chen", "192.0.2.99", "python-requests/2.32.3", "FAILED", "Invalid password", 91, ["AUTOMATED_UA", "CREDENTIAL_STUFFING"]),
            (960, "admin", "10.24.8.14", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0", "SUCCESS", None, 5, []),
            (840, "marcus.chen", "10.24.8.77", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/18.1", "SUCCESS", None, 6, []),
            (720, "alex.rivera", "10.24.8.42", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0", "FAILED", "Invalid password", 14, []),
            (719, "alex.rivera", "10.24.8.42", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0", "SUCCESS", None, 6, []),
            (660, "admin", "198.51.100.88", "curl/8.7.1", "FAILED", "Invalid password", 45, ["AUTOMATED_UA"]),
            (655, "priya.nair", "198.51.100.88", "curl/8.7.1", "FAILED", "Invalid password", 58, ["AUTOMATED_UA"]),
            (650, "alex.rivera", "198.51.100.88", "curl/8.7.1", "FAILED", "Invalid password", 72, ["AUTOMATED_UA", "CREDENTIAL_STUFFING"]),
            (645, "devops", "198.51.100.88", "curl/8.7.1", "FAILED", "Unknown account", 78, ["AUTOMATED_UA", "UNKNOWN_USER", "CREDENTIAL_STUFFING"]),
            (540, "elena.ross", "10.24.15.3", "Mozilla/5.0 (Windows NT 10.0) Edge/131.0", "SUCCESS", None, 5, []),
            (420, "priya.nair", "10.24.12.19", "Mozilla/5.0 (Windows NT 10.0) Firefox/134.0", "SUCCESS", None, 4, []),
            (360, "admin", "203.0.113.45", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0", "FAILED", "Invalid password", 38, ["UNUSUAL_IP"]),
            (359, "admin", "203.0.113.45", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0", "FAILED", "Invalid password", 52, ["UNUSUAL_IP", "RAPID_FIRE"]),
            (358, "admin", "203.0.113.45", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0", "FAILED", "Invalid password", 68, ["UNUSUAL_IP", "RAPID_FIRE"]),
            (240, "admin", "192.0.2.99", "python-requests/2.32.3", "BLOCKED", "IP is blocked by SOC policy", 96, ["BLOCKED_IP", "AUTOMATED_UA"]),
            (180, "priya.nair", "10.24.12.19", "Mozilla/5.0 (Windows NT 10.0) Firefox/134.0", "SUCCESS", None, 5, []),
            (120, "marcus.chen", "10.24.8.77", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Safari/18.1", "SUCCESS", None, 4, []),
            (65, "alex.rivera", "10.24.8.42", "Mozilla/5.0 (Macintosh; Intel Mac OS X) Chrome/131.0", "SUCCESS", None, 5, []),
            (42, "admin", "192.0.2.99", "python-requests/2.32.3", "BLOCKED", "IP is blocked by SOC policy", 96, ["BLOCKED_IP", "AUTOMATED_UA"]),
            (25, "admin", "10.24.8.14", "Mozilla/5.0 (X11; Linux x86_64) Chrome/131.0", "SUCCESS", None, 4, []),
            (20, "admin", "203.0.113.45", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0", "FAILED", "Invalid password", 79, ["UNUSUAL_IP", "BRUTE_FORCE"]),
            (18, "admin", "203.0.113.45", "Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0", "FAILED", "Invalid password", 88, ["UNUSUAL_IP", "BRUTE_FORCE", "RAPID_FIRE"]),
        ]

        for mins_ago, username, ip, ua, status, reason, risk, flags in sample_logs:
            ts = iso_ts(now - timedelta(minutes=mins_ago))
            conn.execute(
                """
                INSERT INTO login_logs (
                    username, user_id, ip_address, user_agent, status,
                    failure_reason, risk_score, anomaly_flags, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (username, user_ids.get(username), ip, ua, status, reason, risk, json.dumps(flags), ts),
            )

        # Seed active & historical alerts
        sample_alerts = [
            (
                "Active Brute-Force Attempt on admin",
                "IP 203.0.113.45 generated 5 failed logins against 'admin' in a short burst using HeadlessChrome.",
                "BRUTE_FORCE",
                "CRITICAL",
                "203.0.113.45",
                "admin",
                88,
                "OPEN",
                18,
            ),
            (
                "Blocked IP Continued Probing",
                "Previously banned IP 192.0.2.99 attempted to authenticate as 'admin' and was rejected at the gateway.",
                "BLOCKED_IP_ATTEMPT",
                "HIGH",
                "192.0.2.99",
                "admin",
                96,
                "OPEN",
                42,
            ),
            (
                "Password Spraying Detected",
                "IP 198.51.100.88 failed logins across 4 distinct usernames (admin, priya.nair, alex.rivera, devops).",
                "CREDENTIAL_STUFFING",
                "HIGH",
                "198.51.100.88",
                "multiple",
                78,
                "ACKNOWLEDGED",
                645,
            ),
            (
                "Automated Client Fingerprint",
                "Initial automated login probe from 192.0.2.99 matched script user-agent 'python-requests/2.32.3'.",
                "SUSPICIOUS_IP",
                "MEDIUM",
                "192.0.2.99",
                "root",
                62,
                "RESOLVED",
                1078,
            ),
        ]

        for title, desc, atype, severity, ip, uname, risk, status, mins_ago in sample_alerts:
            ts = iso_ts(now - timedelta(minutes=mins_ago))
            conn.execute(
                """
                INSERT INTO alerts (
                    title, description, alert_type, severity, ip_address,
                    username, risk_score, status, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (title, desc, atype, severity, ip, uname, risk, status, ts, ts),
            )

        conn.commit()
    finally:
        conn.close()
