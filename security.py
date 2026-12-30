"""Intrusion detection engine, password utilities, and risk scoring for SecureWatch."""

import ipaddress
import json
import re
import sqlite3
from datetime import datetime, timedelta, timezone
from werkzeug.security import check_password_hash, generate_password_hash

from database import iso_ts, utc_now

# Tunable detection thresholds (single source of truth for rules & UI display)
THRESHOLDS = {
    "brute_force_ip_window_min": 10,
    "brute_force_ip_max_failures": 5,
    "account_lockout_failures": 5,
    "account_lockout_minutes": 15,
    "spraying_window_min": 15,
    "spraying_distinct_users": 3,
    "rapid_fire_window_sec": 15,
    "rapid_fire_attempts": 3,
    "suspicious_ip_risk": 60,
    "auto_block_risk": 95,
    "alert_dedupe_minutes": 10,
}

AUTOMATED_UA_TOKENS = (
    "curl/",
    "python-requests",
    "python-urllib",
    "go-http-client",
    "headlesschrome",
    "sqlmap",
    "nikto",
    "hydra",
    "burp",
    "scanner",
    "bot/",
)


def hash_password(raw_password: str) -> str:
    """Hash a plaintext password using scrypt with per-user salt."""
    return generate_password_hash(raw_password, method="scrypt")


def verify_password(password_hash: str, raw_password: str) -> bool:
    """Verify a plaintext password against a stored Werkzeug hash."""
    return check_password_hash(password_hash, raw_password)


def validate_password_strength(password: str) -> tuple[bool, str]:
    """Enforce baseline strong password policy for registration."""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long."
    if not re.search(r"[A-Z]", password):
        return False, "Password must include at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return False, "Password must include at least one lowercase letter."
    if not re.search(r"\d", password):
        return False, "Password must include at least one number."
    if not re.search(r"[^A-Za-z0-9]", password):
        return False, "Password must include at least one special character."
    return True, ""


def get_client_ip(request) -> str:
    """Safely extract the client IP address from the request."""
    forwarded = request.headers.get("X-Forwarded-For", "").split(",")[0].strip()
    candidate = forwarded or (request.remote_addr or "127.0.0.1")
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return "127.0.0.1"


def parse_iso(ts: str | None) -> datetime | None:
    """Parse an ISO-8601 UTC string back into a timezone-aware datetime."""
    if not ts:
        return None
    try:
        normalized = ts.replace("Z", "+00:00")
        dt = datetime.fromisoformat(normalized)
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return None


def is_automated_user_agent(user_agent: str) -> bool:
    """Flag common script/scanner user agents."""
    ua = (user_agent or "").lower()
    return any(token in ua for token in AUTOMATED_UA_TOKENS)


def is_ip_blocked(conn: sqlite3.Connection, ip_address: str) -> bool:
    """Check whether an IP address is currently blocked."""
    row = conn.execute(
        "SELECT status FROM ip_reputation WHERE ip_address = ?",
        (ip_address,),
    ).fetchone()
    return bool(row and row["status"] == "BLOCKED")


def check_account_lock(conn: sqlite3.Connection, user_row: sqlite3.Row | None) -> tuple[bool, str | None]:
    """Check if a user account is locked; automatically release expired locks."""
    if not user_row or not user_row["is_locked"]:
        return False, None

    locked_until = parse_iso(user_row["locked_until"])
    if locked_until and locked_until <= utc_now():
        conn.execute(
            "UPDATE users SET is_locked = 0, locked_until = NULL, failed_streak = 0 WHERE id = ?",
            (user_row["id"],),
        )
        conn.commit()
        return False, None

    return True, user_row["locked_until"]


def _create_alert_if_new(
    conn: sqlite3.Connection,
    title: str,
    description: str,
    alert_type: str,
    severity: str,
    ip_address: str,
    username: str,
    risk_score: int,
    now_iso: str,
) -> dict | None:
    """Insert an alert unless an identical open/acknowledged alert occurred recently."""
    cutoff = iso_ts(utc_now() - timedelta(minutes=THRESHOLDS["alert_dedupe_minutes"]))
    existing = conn.execute(
        """
        SELECT id, severity, risk_score FROM alerts
        WHERE alert_type = ? AND ip_address = ? AND status IN ('OPEN', 'ACKNOWLEDGED')
          AND created_at >= ?
        ORDER BY created_at DESC LIMIT 1
        """,
        (alert_type, ip_address, cutoff),
    ).fetchone()

    severity_rank = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
    if existing:
        # Escalate severity / risk if the ongoing attack got worse
        if risk_score > existing["risk_score"] or severity_rank[severity] > severity_rank[existing["severity"]]:
            conn.execute(
                """
                UPDATE alerts
                SET description = ?, severity = ?, risk_score = ?, updated_at = ?
                WHERE id = ?
                """,
                (description, severity, max(risk_score, existing["risk_score"]), now_iso, existing["id"]),
            )
        return None

    cur = conn.execute(
        """
        INSERT INTO alerts (
            title, description, alert_type, severity, ip_address,
            username, risk_score, status, created_at, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, 'OPEN', ?, ?)
        """,
        (title, description, alert_type, severity, ip_address, username, risk_score, now_iso, now_iso),
    )
    return {
        "id": cur.lastrowid,
        "title": title,
        "alert_type": alert_type,
        "severity": severity,
        "ip_address": ip_address,
        "risk_score": risk_score,
    }


def _upsert_ip_reputation(
    conn: sqlite3.Connection,
    ip_address: str,
    status: str,
    risk_score: int,
    now_iso: str,
    reason: str | None = None,
) -> str:
    """Update rolling IP reputation and return the resulting status."""
    row = conn.execute(
        "SELECT * FROM ip_reputation WHERE ip_address = ?",
        (ip_address,),
    ).fetchone()

    is_failure = status in ("FAILED", "BLOCKED", "LOCKED")
    if row is None:
        new_failed = 1 if is_failure else 0
        new_success = 0 if is_failure else 1
        new_status = "SUSPICIOUS" if risk_score >= THRESHOLDS["suspicious_ip_risk"] else (
            "MONITORED" if is_failure else "TRUSTED"
        )
        conn.execute(
            """
            INSERT INTO ip_reputation (
                ip_address, failed_attempts, success_attempts, risk_score,
                status, reason, blocked_at, first_seen_at, last_seen_at
            ) VALUES (?, ?, ?, ?, ?, ?, NULL, ?, ?)
            """,
            (ip_address, new_failed, new_success, risk_score, new_status, reason or "Observed login activity", now_iso, now_iso),
        )
        return new_status

    new_failed = row["failed_attempts"] + (1 if is_failure else 0)
    new_success = row["success_attempts"] + (0 if is_failure else 1)

    # Blend risk upward rapidly on threats; decay slowly on legitimate logins
    if is_failure:
        new_risk = max(row["risk_score"], risk_score)
    else:
        new_risk = max(5, min(row["risk_score"] - 5, 100))

    new_status = row["status"]
    blocked_at = row["blocked_at"]
    new_reason = reason or row["reason"]

    if row["status"] != "BLOCKED":
        if new_risk >= THRESHOLDS["suspicious_ip_risk"]:
            new_status = "SUSPICIOUS"
        elif new_failed >= 2 and new_status == "TRUSTED":
            new_status = "MONITORED"

    conn.execute(
        """
        UPDATE ip_reputation
        SET failed_attempts = ?, success_attempts = ?, risk_score = ?,
            status = ?, reason = ?, blocked_at = ?, last_seen_at = ?
        WHERE ip_address = ?
        """,
        (new_failed, new_success, new_risk, new_status, new_reason, blocked_at, now_iso, ip_address),
    )
    return new_status


def evaluate_login_attempt(
    conn: sqlite3.Connection,
    username: str,
    ip_address: str,
    user_agent: str,
    status: str,
    user_row: sqlite3.Row | None = None,
    failure_reason: str | None = None,
) -> dict:
    """Analyze a login event, persist log/reputation updates, and emit alerts."""
    now = utc_now()
    now_iso = iso_ts(now)
    flags: list[str] = []
    alerts_created: list[dict] = []
    risk_score = 4 if status == "SUCCESS" else 20
    account_locked_now = False
    reason_for_ip: str | None = None

    # 1. Automated client detection
    if is_automated_user_agent(user_agent):
        flags.append("AUTOMATED_UA")
        risk_score += 22 if status != "SUCCESS" else 10

    # 2. Unknown username probing
    if status == "FAILED" and user_row is None:
        flags.append("UNKNOWN_USER")
        risk_score += 12

    # 3. Blocked IP attempt
    if status == "BLOCKED":
        flags.append("BLOCKED_IP")
        risk_score = max(risk_score, 95)
        reason_for_ip = "Continued attempts while blocked"
        created = _create_alert_if_new(
            conn,
            title="Blocked IP Attempted Login",
            description=f"Blocked IP {ip_address} tried to access '{username}' and was denied.",
            alert_type="BLOCKED_IP_ATTEMPT",
            severity="HIGH",
            ip_address=ip_address,
            username=username,
            risk_score=risk_score,
            now_iso=now_iso,
        )
        if created:
            alerts_created.append(created)

    # 4. Login from a brand-new IP for an existing user
    if status == "SUCCESS" and user_row is not None:
        if user_row["last_login_ip"] and user_row["last_login_ip"] != ip_address:
            flags.append("NEW_IP_LOGIN")
            risk_score += 28
            created = _create_alert_if_new(
                conn,
                title=f"New IP Login for {username}",
                description=f"User '{username}' signed in from a new IP ({ip_address}); previous IP was {user_row['last_login_ip']}.",
                alert_type="NEW_IP_LOGIN",
                severity="LOW",
                ip_address=ip_address,
                username=username,
                risk_score=risk_score,
                now_iso=now_iso,
            )
            if created:
                alerts_created.append(created)

    # 5. Windowed behavioral detection on failed attempts
    if status in ("FAILED", "LOCKED"):
        bf_cutoff = iso_ts(now - timedelta(minutes=THRESHOLDS["brute_force_ip_window_min"]))
        spray_cutoff = iso_ts(now - timedelta(minutes=THRESHOLDS["spraying_window_min"]))
        rapid_cutoff = iso_ts(now - timedelta(seconds=THRESHOLDS["rapid_fire_window_sec"]))

        ip_failures = conn.execute(
            """
            SELECT COUNT(*) FROM login_logs
            WHERE ip_address = ? AND status IN ('FAILED', 'LOCKED') AND created_at >= ?
            """,
            (ip_address, bf_cutoff),
        ).fetchone()[0] + 1  # include current attempt

        distinct_users = conn.execute(
            """
            SELECT COUNT(DISTINCT LOWER(username)) FROM login_logs
            WHERE ip_address = ? AND status IN ('FAILED', 'LOCKED') AND created_at >= ?
            """,
            (ip_address, spray_cutoff),
        ).fetchone()[0]
        # account for current username if not yet present
        already_targeted = conn.execute(
            """
            SELECT 1 FROM login_logs
            WHERE ip_address = ? AND LOWER(username) = LOWER(?)
              AND status IN ('FAILED', 'LOCKED') AND created_at >= ? LIMIT 1
            """,
            (ip_address, username, spray_cutoff),
        ).fetchone()
        if not already_targeted:
            distinct_users += 1

        rapid_attempts = conn.execute(
            """
            SELECT COUNT(*) FROM login_logs
            WHERE ip_address = ? AND created_at >= ?
            """,
            (ip_address, rapid_cutoff),
        ).fetchone()[0] + 1

        if rapid_attempts >= THRESHOLDS["rapid_fire_attempts"]:
            flags.append("RAPID_FIRE")
            risk_score += 20

        if ip_failures >= 3:
            risk_score += min(30, (ip_failures - 2) * 10)

        if distinct_users >= THRESHOLDS["spraying_distinct_users"]:
            flags.append("CREDENTIAL_STUFFING")
            risk_score = max(risk_score, 76)
            reason_for_ip = f"Password spraying across {distinct_users} distinct usernames"
            created = _create_alert_if_new(
                conn,
                title="Password Spraying / Credential Stuffing",
                description=(
                    f"IP {ip_address} failed logins across {distinct_users} different accounts "
                    f"within {THRESHOLDS['spraying_window_min']} minutes."
                ),
                alert_type="CREDENTIAL_STUFFING",
                severity="HIGH" if distinct_users < 5 else "CRITICAL",
                ip_address=ip_address,
                username="multiple",
                risk_score=min(100, risk_score),
                now_iso=now_iso,
            )
            if created:
                alerts_created.append(created)

        if ip_failures >= THRESHOLDS["brute_force_ip_max_failures"]:
            flags.append("BRUTE_FORCE")
            risk_score = max(risk_score, 86)
            reason_for_ip = f"Brute-force attack ({ip_failures} failed logins in {THRESHOLDS['brute_force_ip_window_min']}m)"
            created = _create_alert_if_new(
                conn,
                title=f"Brute-Force Attack Targeting '{username}'",
                description=(
                    f"IP {ip_address} recorded {ip_failures} failed login attempts within "
                    f"{THRESHOLDS['brute_force_ip_window_min']} minutes."
                ),
                alert_type="BRUTE_FORCE",
                severity="CRITICAL",
                ip_address=ip_address,
                username=username,
                risk_score=min(100, risk_score),
                now_iso=now_iso,
            )
            if created:
                alerts_created.append(created)

        # Track per-user consecutive failures & apply temporary account lockout
        if user_row is not None and status == "FAILED":
            new_streak = user_row["failed_streak"] + 1
            if new_streak >= THRESHOLDS["account_lockout_failures"]:
                lock_until = iso_ts(now + timedelta(minutes=THRESHOLDS["account_lockout_minutes"]))
                conn.execute(
                    "UPDATE users SET failed_streak = ?, is_locked = 1, locked_until = ? WHERE id = ?",
                    (new_streak, lock_until, user_row["id"]),
                )
                account_locked_now = True
                flags.append("ACCOUNT_LOCKED")
                risk_score = max(risk_score, 82)
                created = _create_alert_if_new(
                    conn,
                    title=f"Account Locked: {username}",
                    description=(
                        f"Account '{username}' was automatically locked for "
                        f"{THRESHOLDS['account_lockout_minutes']} minutes after {new_streak} consecutive failures "
                        f"(latest IP: {ip_address})."
                    ),
                    alert_type="ACCOUNT_LOCKOUT",
                    severity="HIGH",
                    ip_address=ip_address,
                    username=username,
                    risk_score=min(100, risk_score),
                    now_iso=now_iso,
                )
                if created:
                    alerts_created.append(created)
            else:
                conn.execute(
                    "UPDATE users SET failed_streak = ? WHERE id = ?",
                    (new_streak, user_row["id"]),
                )

    elif status == "SUCCESS" and user_row is not None:
        conn.execute(
            """
            UPDATE users
            SET failed_streak = 0, is_locked = 0, locked_until = NULL,
                last_login_at = ?, last_login_ip = ?
            WHERE id = ?
            """,
            (now_iso, ip_address, user_row["id"]),
        )

    risk_score = max(0, min(100, risk_score))

    # Persist the login log entry
    conn.execute(
        """
        INSERT INTO login_logs (
            username, user_id, ip_address, user_agent, status,
            failure_reason, risk_score, anomaly_flags, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            username,
            user_row["id"] if user_row is not None else None,
            ip_address,
            (user_agent or "Unknown")[:250],
            status,
            failure_reason,
            risk_score,
            json.dumps(sorted(set(flags))),
            now_iso,
        ),
    )

    # Update IP reputation table
    ip_status = _upsert_ip_reputation(
        conn, ip_address, status, risk_score, now_iso, reason_for_ip
    )

    # Auto-escalate suspicious IP alert if threshold crossed
    if ip_status == "SUSPICIOUS" and "BRUTE_FORCE" not in flags and "CREDENTIAL_STUFFING" not in flags:
        created = _create_alert_if_new(
            conn,
            title=f"Suspicious IP Activity: {ip_address}",
            description=f"IP {ip_address} crossed the risk threshold (score {risk_score}/100) while targeting '{username}'.",
            alert_type="SUSPICIOUS_IP",
            severity="MEDIUM" if risk_score < 75 else "HIGH",
            ip_address=ip_address,
            username=username,
            risk_score=risk_score,
            now_iso=now_iso,
        )
        if created:
            alerts_created.append(created)

    conn.commit()
    return {
        "risk_score": risk_score,
        "anomaly_flags": sorted(set(flags)),
        "alerts_created": alerts_created,
        "account_locked": account_locked_now,
        "ip_status": ip_status,
    }


def simulate_attack(conn: sqlite3.Connection, scenario: str) -> dict:
    """Trigger safe, synthetic intrusion events (RFC 5737 test IPs) for live testing."""
    results = []
    if scenario == "brute_force":
        ip = "203.0.113.77"
        target_user = "marcus.chen"
        user_row = conn.execute("SELECT * FROM users WHERE username = ?", (target_user,)).fetchone()
        for _ in range(5):
            res = evaluate_login_attempt(
                conn,
                username=target_user,
                ip_address=ip,
                user_agent="Mozilla/5.0 (X11; Linux x86_64) HeadlessChrome/130.0",
                status="FAILED",
                user_row=user_row,
                failure_reason="Invalid password (simulated)",
            )
            results.append(res)
            # refresh user row for streak / lock updates
            user_row = conn.execute("SELECT * FROM users WHERE username = ?", (target_user,)).fetchone()
        return {
            "scenario": "brute_force",
            "events_generated": len(results),
            "source_ip": ip,
            "summary": f"Simulated 5 brute-force attempts against '{target_user}' from {ip}.",
            "alerts_triggered": sum(len(r["alerts_created"]) for r in results),
        }

    if scenario == "password_spray":
        ip = "198.51.100.204"
        targets = ["admin", "alex.rivera", "priya.nair", "finance.bot"]
        for uname in targets:
            user_row = conn.execute("SELECT * FROM users WHERE username = ?", (uname,)).fetchone()
            res = evaluate_login_attempt(
                conn,
                username=uname,
                ip_address=ip,
                user_agent="python-requests/2.32.3",
                status="FAILED",
                user_row=user_row,
                failure_reason="Invalid password (simulated)" if user_row else "Unknown account (simulated)",
            )
            results.append(res)
        return {
            "scenario": "password_spray",
            "events_generated": len(results),
            "source_ip": ip,
            "summary": f"Simulated password spraying across {len(targets)} usernames from {ip}.",
            "alerts_triggered": sum(len(r["alerts_created"]) for r in results),
        }

    if scenario == "blocked_probe":
        ip = "192.0.2.99"
        # Ensure IP is marked blocked first
        conn.execute(
            """
            INSERT INTO ip_reputation (ip_address, failed_attempts, success_attempts, risk_score, status, reason, blocked_at, first_seen_at, last_seen_at)
            VALUES (?, 1, 0, 96, 'BLOCKED', 'Simulated known threat actor', ?, ?, ?)
            ON CONFLICT(ip_address) DO UPDATE SET status='BLOCKED'
            """,
            (ip, iso_ts(), iso_ts(), iso_ts()),
        )
        conn.commit()
        user_row = conn.execute("SELECT * FROM users WHERE username = ?", ("admin",)).fetchone()
        res = evaluate_login_attempt(
            conn,
            username="admin",
            ip_address=ip,
            user_agent="curl/8.7.1",
            status="BLOCKED",
            user_row=user_row,
            failure_reason="IP is blocked by SOC policy (simulated)",
        )
        return {
            "scenario": "blocked_probe",
            "events_generated": 1,
            "source_ip": ip,
            "summary": f"Simulated blocked IP probe from {ip} against 'admin'.",
            "alerts_triggered": len(res["alerts_created"]),
        }

    raise ValueError(f"Unknown simulation scenario: {scenario}")
