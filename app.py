"""SecureWatch — Flask web application and SOC monitoring API."""

import csv
import io
import json
import os
import secrets
from datetime import timedelta
from functools import wraps

from flask import (
    Flask,
    Response,
    flash,
    g,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)

from database import get_connection, init_db, iso_ts, seed_demo_data, utc_now
from security import (
    THRESHOLDS,
    check_account_lock,
    evaluate_login_attempt,
    get_client_ip,
    hash_password,
    is_ip_blocked,
    simulate_attack,
    validate_password_strength,
    verify_password,
)

app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(hours=8)

# Initialize database schema and demo telemetry on startup
init_db()
seed_demo_data()


def get_db():
    """Return a request-scoped SQLite connection."""
    if "db" not in g:
        g.db = get_connection()
    return g.db


@app.teardown_appcontext
def close_db(_exc=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def get_csrf_token() -> str:
    """Create or return the session CSRF token."""
    if "csrf_token" not in session:
        session["csrf_token"] = secrets.token_urlsafe(24)
    return session["csrf_token"]


def verify_csrf() -> bool:
    """Validate CSRF token submitted via form field or X-CSRF-Token header."""
    expected = session.get("csrf_token")
    submitted = request.headers.get("X-CSRF-Token") or request.form.get("csrf_token")
    return bool(expected and submitted and secrets.compare_digest(expected, submitted))


@app.context_processor
def inject_globals():
    return {
        "csrf_token": get_csrf_token,
        "current_user": g.get("user"),
        "thresholds": THRESHOLDS,
    }


@app.before_request
def load_current_user():
    g.user = None
    uid = session.get("user_id")
    if uid:
        row = get_db().execute(
            "SELECT id, username, email, role, is_locked, last_login_at, last_login_ip, created_at FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
        if row:
            g.user = dict(row)
        else:
            session.clear()


@app.after_request
def add_security_headers(response):
    """Apply baseline hardening HTTP response headers."""
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not g.user:
            flash("Please sign in to continue.", "info")
            return redirect(url_for("login"))
        return fn(*args, **kwargs)

    return wrapper


def admin_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not g.user:
            if request.path.startswith("/api/"):
                return jsonify({"error": "Authentication required."}), 401
            flash("Admin authentication required.", "warning")
            return redirect(url_for("login"))
        if g.user["role"] != "admin":
            if request.path.startswith("/api/"):
                return jsonify({"error": "Administrator privileges required."}), 403
            flash("Access restricted to SOC administrators.", "danger")
            return redirect(url_for("dashboard"))
        return fn(*args, **kwargs)

    return wrapper


# ---------------------------------------------------------------------------
# Web Views
# ---------------------------------------------------------------------------


@app.route("/")
def index():
    if g.user:
        return redirect(url_for("admin_dashboard" if g.user["role"] == "admin" else "dashboard"))
    return redirect(url_for("login"))


@app.route("/favicon.ico")
def favicon():
    return Response(status=204)


@app.route("/login", methods=["GET", "POST"])
def login():
    if g.user:
        return redirect(url_for("admin_dashboard" if g.user["role"] == "admin" else "dashboard"))

    if request.method == "POST":
        if not verify_csrf():
            flash("Session security token expired. Please try again.", "warning")
            return render_template("login.html"), 400

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        client_ip = get_client_ip(request)
        user_agent = request.headers.get("User-Agent", "Unknown")

        if not username or not password:
            flash("Please enter both username and password.", "warning")
            return render_template("login.html"), 400

        db = get_db()
        user_row = db.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?",
            (username, username),
        ).fetchone()

        # 1. Enforce IP blocklist first
        if is_ip_blocked(db, client_ip):
            evaluate_login_attempt(
                db, username, client_ip, user_agent, "BLOCKED", user_row, "IP is blocked by SOC policy"
            )
            flash("Access denied. Your IP address is temporarily blocked by SecureWatch policy.", "danger")
            return render_template("login.html"), 403

        # 2. Enforce account lockout if active
        locked, locked_until = check_account_lock(db, user_row)
        if locked:
            evaluate_login_attempt(
                db,
                user_row["username"],
                client_ip,
                user_agent,
                "LOCKED",
                user_row,
                f"Account locked until {locked_until}",
            )
            flash(
                "This account is temporarily locked due to repeated failed login attempts. "
                "Please wait or contact an administrator.",
                "danger",
            )
            return render_template("login.html"), 423

        # 3. Verify credentials using constant-time password hash check
        if user_row and verify_password(user_row["password_hash"], password):
            evaluate_login_attempt(
                db, user_row["username"], client_ip, user_agent, "SUCCESS", user_row, None
            )
            session.clear()
            session.permanent = True
            session["user_id"] = user_row["id"]
            session["csrf_token"] = secrets.token_urlsafe(24)
            flash(f"Welcome back, {user_row['username']}. Session verified.", "success")
            return redirect(url_for("admin_dashboard" if user_row["role"] == "admin" else "dashboard"))

        # 4. Failed attempt -> evaluate intrusion rules
        reason = "Invalid password" if user_row else "Unknown account"
        result = evaluate_login_attempt(
            db, username, client_ip, user_agent, "FAILED", user_row, reason
        )

        if result["account_locked"]:
            flash(
                f"Too many failed attempts. Account locked for {THRESHOLDS['account_lockout_minutes']} minutes.",
                "danger",
            )
        elif result["alerts_created"]:
            flash("Invalid credentials. Suspicious activity detected and logged for SOC review.", "danger")
        else:
            flash("Invalid username or password.", "danger")
        return render_template("login.html"), 401

    return render_template("login.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if g.user:
        return redirect(url_for("admin_dashboard" if g.user["role"] == "admin" else "dashboard"))

    if request.method == "POST":
        if not verify_csrf():
            flash("Session security token expired. Please try again.", "warning")
            return render_template("register.html"), 400

        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm = request.form.get("confirm_password", "")

        if len(username) < 3 or len(username) > 32 or not username.replace(".", "").replace("_", "").isalnum():
            flash("Username must be 3–32 characters (letters, numbers, dots, or underscores).", "warning")
            return render_template("register.html", form_username=username, form_email=email), 400

        if "@" not in email or "." not in email.split("@")[-1]:
            flash("Please provide a valid email address.", "warning")
            return render_template("register.html", form_username=username, form_email=email), 400

        valid_pw, pw_msg = validate_password_strength(password)
        if not valid_pw:
            flash(pw_msg, "warning")
            return render_template("register.html", form_username=username, form_email=email), 400

        if password != confirm:
            flash("Passwords do not match.", "warning")
            return render_template("register.html", form_username=username, form_email=email), 400

        db = get_db()
        exists = db.execute(
            "SELECT id FROM users WHERE username = ? OR email = ?",
            (username, email),
        ).fetchone()
        if exists:
            flash("An account with that username or email already exists.", "danger")
            return render_template("register.html", form_username=username, form_email=email), 409

        now_iso = iso_ts()
        pw_hash = hash_password(password)
        db.execute(
            """
            INSERT INTO users (username, email, password_hash, role, created_at)
            VALUES (?, ?, ?, 'user', ?)
            """,
            (username, email, pw_hash, now_iso),
        )
        db.commit()

        flash("Account created securely with salted scrypt password hashing. You can now sign in.", "success")
        return redirect(url_for("login"))

    return render_template("register.html")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    flash("You have been signed out safely.", "info")
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required
def dashboard():
    db = get_db()
    recent_events = db.execute(
        """
        SELECT id, ip_address, user_agent, status, failure_reason, risk_score, anomaly_flags, created_at
        FROM login_logs
        WHERE LOWER(username) = LOWER(?)
        ORDER BY created_at DESC LIMIT 20
        """,
        (g.user["username"],),
    ).fetchall()

    parsed_events = []
    for row in recent_events:
        d = dict(row)
        d["anomaly_flags"] = json.loads(d["anomaly_flags"] or "[]")
        parsed_events.append(d)

    total_success = sum(1 for e in parsed_events if e["status"] == "SUCCESS")
    total_failed = sum(1 for e in parsed_events if e["status"] in ("FAILED", "LOCKED", "BLOCKED"))
    max_risk = max((e["risk_score"] for e in parsed_events), default=0)

    return render_template(
        "dashboard.html",
        events=parsed_events,
        total_success=total_success,
        total_failed=total_failed,
        max_risk=max_risk,
    )


@app.route("/admin")
@admin_required
def admin_dashboard():
    return render_template("admin.html")


# ---------------------------------------------------------------------------
# SOC Admin REST API
# ---------------------------------------------------------------------------


@app.route("/api/overview")
@admin_required
def api_overview():
    db = get_db()
    now = utc_now()
    cutoff_24h = iso_ts(now - timedelta(hours=24))

    total_events_24h = db.execute(
        "SELECT COUNT(*) FROM login_logs WHERE created_at >= ?", (cutoff_24h,)
    ).fetchone()[0]
    failed_24h = db.execute(
        "SELECT COUNT(*) FROM login_logs WHERE status IN ('FAILED', 'LOCKED', 'BLOCKED') AND created_at >= ?",
        (cutoff_24h,),
    ).fetchone()[0]
    success_24h = db.execute(
        "SELECT COUNT(*) FROM login_logs WHERE status = 'SUCCESS' AND created_at >= ?",
        (cutoff_24h,),
    ).fetchone()[0]
    open_alerts = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE status = 'OPEN'"
    ).fetchone()[0]
    critical_alerts = db.execute(
        "SELECT COUNT(*) FROM alerts WHERE status IN ('OPEN', 'ACKNOWLEDGED') AND severity = 'CRITICAL'"
    ).fetchone()[0]
    suspicious_ips = db.execute(
        "SELECT COUNT(*) FROM ip_reputation WHERE status IN ('SUSPICIOUS', 'BLOCKED')"
    ).fetchone()[0]
    blocked_ips = db.execute(
        "SELECT COUNT(*) FROM ip_reputation WHERE status = 'BLOCKED'"
    ).fetchone()[0]
    locked_accounts = db.execute(
        "SELECT COUNT(*) FROM users WHERE is_locked = 1"
    ).fetchone()[0]
    total_users = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]

    # Build 24 hourly buckets for the timeline chart
    logs_24h = db.execute(
        "SELECT status, created_at FROM login_logs WHERE created_at >= ?",
        (cutoff_24h,),
    ).fetchall()

    buckets = {}
    labels = []
    for hours_ago in range(23, -1, -1):
        slot_dt = (now - timedelta(hours=hours_ago)).replace(minute=0, second=0, microsecond=0)
        key = slot_dt.strftime("%Y-%m-%dT%H")
        buckets[key] = {"label": slot_dt.strftime("%H:00"), "success": 0, "failed": 0, "blocked": 0}
        labels.append(key)

    for row in logs_24h:
        hour_key = row["created_at"][:13]
        if hour_key in buckets:
            if row["status"] == "SUCCESS":
                buckets[hour_key]["success"] += 1
            elif row["status"] == "BLOCKED":
                buckets[hour_key]["blocked"] += 1
            else:
                buckets[hour_key]["failed"] += 1

    timeline = [buckets[k] for k in labels]

    # Threat breakdown by alert type
    type_rows = db.execute(
        "SELECT alert_type, COUNT(*) as count FROM alerts GROUP BY alert_type ORDER BY count DESC"
    ).fetchall()

    # Global risk posture score (0–100)
    avg_risk = db.execute(
        "SELECT COALESCE(AVG(risk_score), 0) FROM login_logs WHERE created_at >= ?",
        (cutoff_24h,),
    ).fetchone()[0]
    posture_score = min(100, round(avg_risk + (critical_alerts * 12) + (open_alerts * 4)))

    return jsonify(
        {
            "kpis": {
                "total_events_24h": total_events_24h,
                "failed_24h": failed_24h,
                "success_24h": success_24h,
                "open_alerts": open_alerts,
                "critical_alerts": critical_alerts,
                "suspicious_ips": suspicious_ips,
                "blocked_ips": blocked_ips,
                "locked_accounts": locked_accounts,
                "total_users": total_users,
                "posture_score": posture_score,
            },
            "timeline": timeline,
            "alert_types": [dict(r) for r in type_rows],
            "updated_at": iso_ts(now),
        }
    )


@app.route("/api/logs")
@admin_required
def api_logs():
    db = get_db()
    status_filter = request.args.get("status", "ALL").upper()
    query = request.args.get("q", "").strip()
    limit = min(200, max(10, request.args.get("limit", 80, type=int)))

    sql = "SELECT * FROM login_logs WHERE 1=1"
    params = []

    if status_filter in ("SUCCESS", "FAILED", "BLOCKED", "LOCKED"):
        sql += " AND status = ?"
        params.append(status_filter)

    if query:
        sql += " AND (LOWER(username) LIKE ? OR ip_address LIKE ? OR LOWER(COALESCE(failure_reason, '')) LIKE ?)"
        like = f"%{query.lower()}%"
        params.extend([like, like, like])

    sql += " ORDER BY created_at DESC LIMIT ?"
    params.append(limit)

    rows = db.execute(sql, params).fetchall()
    logs = []
    for r in rows:
        item = dict(r)
        item["anomaly_flags"] = json.loads(item["anomaly_flags"] or "[]")
        logs.append(item)

    return jsonify({"logs": logs})


@app.route("/api/logs/export")
@admin_required
def api_logs_export():
    db = get_db()
    rows = db.execute(
        "SELECT id, created_at, username, ip_address, status, risk_score, anomaly_flags, failure_reason, user_agent "
        "FROM login_logs ORDER BY created_at DESC LIMIT 500"
    ).fetchall()

    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["ID", "Timestamp (UTC)", "Username", "IP Address", "Status", "Risk Score", "Anomaly Flags", "Reason", "User Agent"])
    for r in rows:
        writer.writerow([r["id"], r["created_at"], r["username"], r["ip_address"], r["status"], r["risk_score"], r["anomaly_flags"], r["failure_reason"] or "", r["user_agent"] or ""])

    return Response(
        buffer.getvalue(),
        mimetype="text/csv",
        headers={"Content-Disposition": "attachment; filename=securewatch-login-logs.csv"},
    )


@app.route("/api/alerts")
@admin_required
def api_alerts():
    db = get_db()
    status_filter = request.args.get("status", "ALL").upper()
    sql = "SELECT * FROM alerts"
    params = []
    if status_filter in ("OPEN", "ACKNOWLEDGED", "RESOLVED"):
        sql += " WHERE status = ?"
        params.append(status_filter)
    sql += " ORDER BY CASE status WHEN 'OPEN' THEN 1 WHEN 'ACKNOWLEDGED' THEN 2 ELSE 3 END, created_at DESC LIMIT 100"

    rows = db.execute(sql, params).fetchall()
    return jsonify({"alerts": [dict(r) for r in rows]})


@app.route("/api/alerts/<int:alert_id>/status", methods=["POST"])
@admin_required
def api_update_alert(alert_id: int):
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403

    payload = request.get_json(silent=True) or {}
    new_status = str(payload.get("status", "")).upper()
    if new_status not in ("OPEN", "ACKNOWLEDGED", "RESOLVED"):
        return jsonify({"error": "Invalid alert status."}), 400

    db = get_db()
    cur = db.execute(
        "UPDATE alerts SET status = ?, updated_at = ? WHERE id = ?",
        (new_status, iso_ts(), alert_id),
    )
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "Alert not found."}), 404
    return jsonify({"ok": True, "id": alert_id, "status": new_status})


@app.route("/api/ips")
@admin_required
def api_ips():
    db = get_db()
    rows = db.execute(
        """
        SELECT r.*,
               (SELECT COUNT(DISTINCT LOWER(l.username))
                FROM login_logs l
                WHERE l.ip_address = r.ip_address) AS distinct_users
        FROM ip_reputation r
        ORDER BY CASE r.status WHEN 'BLOCKED' THEN 1 WHEN 'SUSPICIOUS' THEN 2 WHEN 'MONITORED' THEN 3 ELSE 4 END,
                 r.risk_score DESC, r.last_seen_at DESC
        """
    ).fetchall()
    return jsonify({"ips": [dict(r) for r in rows]})


@app.route("/api/ips/action", methods=["POST"])
@admin_required
def api_ip_action():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403

    payload = request.get_json(silent=True) or {}
    ip_address = str(payload.get("ip_address", "")).strip()
    action = str(payload.get("action", "")).lower()

    if not ip_address or action not in ("block", "unblock", "trust"):
        return jsonify({"error": "Invalid IP or action."}), 400

    db = get_db()
    now_iso = iso_ts()
    if action == "block":
        db.execute(
            """
            UPDATE ip_reputation
            SET status = 'BLOCKED', blocked_at = ?, risk_score = MAX(risk_score, 90),
                reason = 'Manually blocked by SOC administrator', last_seen_at = ?
            WHERE ip_address = ?
            """,
            (now_iso, now_iso, ip_address),
        )
    elif action == "unblock":
        db.execute(
            """
            UPDATE ip_reputation
            SET status = 'MONITORED', blocked_at = NULL, risk_score = MIN(risk_score, 55),
                reason = 'Unblocked by SOC administrator — under observation', last_seen_at = ?
            WHERE ip_address = ?
            """,
            (now_iso, ip_address),
        )
    elif action == "trust":
        db.execute(
            """
            UPDATE ip_reputation
            SET status = 'TRUSTED', blocked_at = NULL, risk_score = 5,
                reason = 'Marked trusted by SOC administrator', last_seen_at = ?
            WHERE ip_address = ?
            """,
            (now_iso, ip_address),
        )

    db.commit()
    return jsonify({"ok": True, "ip_address": ip_address, "action": action})


@app.route("/api/users")
@admin_required
def api_users():
    db = get_db()
    rows = db.execute(
        """
        SELECT id, username, email, role, is_locked, locked_until, failed_streak,
               last_login_at, last_login_ip, created_at
        FROM users
        ORDER BY CASE role WHEN 'admin' THEN 1 ELSE 2 END, username ASC
        """
    ).fetchall()
    return jsonify({"users": [dict(r) for r in rows]})


@app.route("/api/users/<int:user_id>/unlock", methods=["POST"])
@admin_required
def api_unlock_user(user_id: int):
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403

    db = get_db()
    cur = db.execute(
        "UPDATE users SET is_locked = 0, locked_until = NULL, failed_streak = 0 WHERE id = ?",
        (user_id,),
    )
    db.commit()
    if cur.rowcount == 0:
        return jsonify({"error": "User not found."}), 404
    return jsonify({"ok": True, "user_id": user_id})


@app.route("/api/simulate", methods=["POST"])
@admin_required
def api_simulate():
    if not verify_csrf():
        return jsonify({"error": "Invalid CSRF token."}), 403

    payload = request.get_json(silent=True) or {}
    scenario = str(payload.get("scenario", ""))
    try:
        result = simulate_attack(get_db(), scenario)
        return jsonify(result)
    except ValueError as exc:
        return jsonify({"error": str(exc)}), 400


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 5000))
    debug = os.environ.get("FLASK_DEBUG", "0") == "1"
    app.run(host="0.0.0.0", port=port, debug=debug)
