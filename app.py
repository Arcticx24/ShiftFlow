import csv
import hashlib
import io
import os
import re
import secrets
import smtplib
from datetime import date, datetime, time, timedelta
from email.message import EmailMessage
from email.utils import formataddr
from functools import wraps
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse
from zoneinfo import ZoneInfo

import mysql.connector
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHash, VerifyMismatchError
from dotenv import load_dotenv
from flask import (
    Flask,
    Response,
    abort,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from mysql.connector import pooling
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash

load_dotenv()

app = Flask(
    __name__,
    template_folder=".",
    static_folder="static",
    static_url_path="/static",
)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1, x_prefix=1)

IS_PROD = os.getenv("FLASK_ENV", "development").lower() == "production"
app.secret_key = os.getenv("SECRET_KEY") or secrets.token_hex(32)
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=IS_PROD,
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
)

BRAND_NAME = os.getenv("BRAND_NAME", "ShiftFlow")
APP_TZ = ZoneInfo(os.getenv("APP_TIMEZONE", "Asia/Kolkata"))
OFFICE_START = time(9, 30)
SHIFT_TARGET_MINS = 480
OTP_EXPIRE_MINUTES = int(os.getenv("OTP_EXPIRE_MINUTES", "5"))

SMTP_HOST = os.getenv("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.getenv("SMTP_PORT", "587"))
SMTP_USER = os.getenv("MAIL_USER") or os.getenv("SMTP_USER", "")
SMTP_PASS = os.getenv("MAIL_APP_PASSWORD") or os.getenv("SMTP_PASS", "")
SENDER_LOGO_URL = os.getenv("SENDER_LOGO_URL", "").strip()
LOGO_VERSION = os.getenv("LOGO_VERSION", "").strip()

_argon2_hasher = PasswordHasher()

ROLE_LABELS = {
    "employee": "Employee",
    "manager": "Manager",
    "hr": "HR",
    "admin": "Admin (Owner)",
}


def now_local() -> datetime:
    return datetime.now(APP_TZ).replace(tzinfo=None)


def today_local() -> date:
    return now_local().date()


def build_db_config() -> dict:
    host = os.getenv("DB_HOST", "localhost").strip()
    is_local = host in ("localhost", "127.0.0.1", "::1")

    cfg = {
        "host": host,
        "port": int(os.getenv("DB_PORT", "3306")),
        "user": (os.getenv("APP_DB_USER") or os.getenv("DB_USER", "root")).strip(),
        "password": os.getenv("APP_DB_PASSWORD") or os.getenv("DB_PASSWORD", ""),
        "database": os.getenv("DB_NAME", "leave_system").strip(),
        "autocommit": False,
        "connection_timeout": 10,
        "use_pure": True,
    }

    if not is_local:
        cfg["ssl_disabled"] = False
        ca_path = os.getenv("DB_CA_PATH", "").strip()
        if not ca_path and os.path.isfile("/etc/ssl/certs/ca-certificates.crt"):
            ca_path = "/etc/ssl/certs/ca-certificates.crt"
        if ca_path and os.path.isfile(ca_path):
            cfg["ssl_ca"] = ca_path
            cfg["ssl_verify_cert"] = True

    return cfg


_db_pool = None


def get_db():
    global _db_pool
    if _db_pool is None:
        default_pool_size = "1" if os.getenv("VERCEL") else "5"
        _db_pool = pooling.MySQLConnectionPool(
            pool_name="shiftflow_pool",
            pool_size=int(os.getenv("DB_POOL_SIZE", default_pool_size)),
            pool_reset_session=True,
            **build_db_config(),
        )
    conn = _db_pool.get_connection()
    conn.ping(reconnect=True, attempts=3, delay=1)
    return conn


def hash_password(plain_password: str) -> str:
    return _argon2_hasher.hash(plain_password)


def verify_and_upgrade_password(cur, db, user: dict, plain_password: str) -> bool:
    stored = (user.get("password_hash") or "").strip()
    if not stored:
        return False

    if stored.startswith("$argon2"):
        try:
            _argon2_hasher.verify(stored, plain_password)
            if _argon2_hasher.check_needs_rehash(stored):
                cur.execute(
                    "UPDATE users SET password_hash = %s WHERE id = %s",
                    (hash_password(plain_password), user["id"]),
                )
                db.commit()
            return True
        except (VerifyMismatchError, InvalidHash):
            return False

    if stored.count("$") == 2 and stored.split("$", 1)[0]:
        try:
            if check_password_hash(stored, plain_password):
                cur.execute(
                    "UPDATE users SET password_hash = %s WHERE id = %s",
                    (hash_password(plain_password), user["id"]),
                )
                db.commit()
                return True
            return False
        except ValueError:
            return False

    if secrets.compare_digest(stored, plain_password):
        cur.execute(
            "UPDATE users SET password_hash = %s WHERE id = %s",
            (hash_password(plain_password), user["id"]),
        )
        db.commit()
        return True

    return False


def init_db():
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute("SHOW TABLES LIKE 'users'")
        if cur.fetchone():
            return

        cur.execute("""
            CREATE TABLE IF NOT EXISTS departments (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(100) NOT NULL UNIQUE
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                full_name VARCHAR(120) NOT NULL,
                email VARCHAR(160) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                role ENUM('employee','manager','hr','admin') NOT NULL DEFAULT 'employee',
                department_id INT NULL,
                manager_id INT NULL,
                dob DATE NULL,
                is_active TINYINT(1) NOT NULL DEFAULT 1,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (department_id) REFERENCES departments(id) ON DELETE SET NULL,
                FOREIGN KEY (manager_id) REFERENCES users(id) ON DELETE SET NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS attendance (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                work_date DATE NOT NULL,
                check_in DATETIME NOT NULL,
                check_out DATETIME NULL,
                status ENUM('present','late') NOT NULL DEFAULT 'present',
                UNIQUE KEY uq_user_date (user_id, work_date),
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS leave_types (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(80) NOT NULL UNIQUE,
                yearly_quota INT NOT NULL DEFAULT 12
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS leave_requests (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                leave_type_id INT NOT NULL,
                start_date DATE NOT NULL,
                end_date DATE NOT NULL,
                days INT NOT NULL,
                reason VARCHAR(255) NOT NULL,
                status ENUM('pending','approved','rejected','cancelled') NOT NULL DEFAULT 'pending',
                reviewed_by INT NULL,
                reviewed_at DATETIME NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
                FOREIGN KEY (leave_type_id) REFERENCES leave_types(id) ON DELETE CASCADE
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS holidays (
                id INT AUTO_INCREMENT PRIMARY KEY,
                holiday_date DATE NOT NULL UNIQUE,
                name VARCHAR(120) NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS login_otps (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                otp_hash VARCHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS password_resets (
                id INT AUTO_INCREMENT PRIMARY KEY,
                user_id INT NOT NULL,
                token_hash VARCHAR(64) NOT NULL,
                expires_at DATETIME NOT NULL,
                used TINYINT(1) NOT NULL DEFAULT 0,
                FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
            )
        """)

        cur.execute("INSERT IGNORE INTO leave_types (name, yearly_quota) VALUES ('Casual Leave', 12), ('Sick Leave', 10), ('Earned Leave', 15)")
        cur.execute("INSERT IGNORE INTO departments (name) VALUES ('Engineering'), ('Human Resources'), ('Operations'), ('Finance')")

        cur.execute("SELECT id FROM users WHERE role = 'admin' LIMIT 1")
        if not cur.fetchone():
            admin_email = os.getenv("ADMIN_EMAIL", "admin@shiftflow.local").strip().lower()
            admin_pass = os.getenv("ADMIN_PASSWORD", "Admin@1234")
            admin_name = os.getenv("ADMIN_NAME", "System Owner")
            cur.execute(
                """
                INSERT INTO users (full_name, email, password_hash, role, is_active)
                VALUES (%s, %s, %s, 'admin', 1)
                """,
                (admin_name, admin_email, hash_password(admin_pass)),
            )
        db.commit()
    finally:
        cur.close()
        db.close()


def _with_version(url: str, version: str) -> str:
    if not url or not version:
        return url
    parsed = urlparse(url)
    query = dict(parse_qsl(parsed.query))
    query["v"] = version
    return urlunparse(parsed._replace(query=urlencode(query)))


def _resolve_logo_path() -> str | None:
    candidates = (
        os.path.join(app.root_path, "static", "shiftflow-logo.png"),
        os.path.join(app.root_path, "shiftflow-logo.png"),
    )
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate
    return None


def send_email(to_addr: str, subject: str, body: str) -> bool:
    if not SMTP_USER or not SMTP_PASS:
        print(f"\n--- [{BRAND_NAME} DEV EMAIL] ---\nTo: {to_addr}\nSubject: {subject}\n\n{body}\n-------------------------\n")
        return True

    logo_path = _resolve_logo_path()
    cid = "shiftflow_logo"
    use_external_url = bool(SENDER_LOGO_URL)

    if use_external_url:
        logo_src = _with_version(SENDER_LOGO_URL, LOGO_VERSION)
        logo_cell = (
            f'<img src="{logo_src}" width="36" height="36" alt="{BRAND_NAME}" '
            f'style="border-radius:9px;display:block;border:0;">'
        )
    elif logo_path:
        logo_cell = (
            f'<img src="cid:{cid}" width="36" height="36" alt="{BRAND_NAME}" '
            f'style="border-radius:9px;display:block;border:0;">'
        )
    else:
        logo_cell = (
            '<div style="width:36px;height:36px;background:#FFE3B3;border-radius:9px;'
            'text-align:center;line-height:36px;font-weight:800;font-size:18px;color:#038175;">'
            "&#8644;</div>"
        )

    otp_block = ""
    otp_match = re.search(r"\b(\d{6})\b", subject)
    if otp_match and "Verification Code" in subject:
        code_val = otp_match.group(1)
        otp_block = (
            f'<div style="margin:0 0 18px;padding:14px 18px;background:#eff7f5;border:1.5px dashed #059688;'
            f'border-radius:10px;text-align:center;">'
            f'<div style="font-size:11px;font-weight:700;letter-spacing:1px;text-transform:uppercase;color:#038175;">'
            f'Tap &amp; Copy Verification Code</div>'
            f'<div style="margin-top:6px;font-size:28px;font-weight:700;letter-spacing:6px;font-family:monospace;'
            f'color:#132220;user-select:all;-webkit-user-select:all;">{code_val}</div>'
            f'</div>'
        )

    safe_html_body = (
        body.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("\n", "<br>")
    )

    html_content = f"""\
    <!doctype html>
    <html>
    <body style="margin:0;padding:24px;background:#f4f9f8;font-family:'Segoe UI',Arial,sans-serif;color:#101e1c;">
      <table role="presentation" width="100%" cellspacing="0" cellpadding="0" style="max-width:520px;margin:0 auto;background:#ffffff;border:1px solid #cfe2dd;border-radius:16px;overflow:hidden;">
        <tr>
          <td style="background:linear-gradient(90deg,#038175,#0BB68C);padding:20px 26px;">
            <table role="presentation" cellspacing="0" cellpadding="0">
              <tr>
                <td>{logo_cell}</td>
                <td style="padding-left:12px;">
                  <div style="font-size:20px;font-weight:700;color:#ffffff;line-height:1.1;">{BRAND_NAME}</div>
                  <div style="font-size:11px;font-weight:600;letter-spacing:1.2px;text-transform:uppercase;color:#FFE3B3;">Workforce Operations</div>
                </td>
              </tr>
            </table>
          </td>
        </tr>
        <tr>
          <td style="padding:26px;font-size:15px;line-height:1.65;color:#1e2f2c;">
            {otp_block}
            {safe_html_body}
          </td>
        </tr>
      </table>
    </body>
    </html>
    """

    msg = EmailMessage()
    msg["From"] = formataddr((BRAND_NAME, SMTP_USER))
    msg["To"] = to_addr
    msg["Subject"] = subject
    msg.set_content(body)
    msg.add_alternative(html_content, subtype="html")

    if not use_external_url and logo_path:
        with open(logo_path, "rb") as f:
            msg.get_payload()[-1].add_related(
                f.read(),
                maintype="image",
                subtype="png",
                cid=f"<{cid}>",
                filename="shiftflow-logo.png",
            )

    try:
        with smtplib.SMTP(SMTP_HOST, SMTP_PORT, timeout=15) as server:
            server.ehlo()
            server.starttls()
            server.ehlo()
            server.login(SMTP_USER, SMTP_PASS)
            server.send_message(msg)
        return True
    except Exception as exc:
        print(f"[SMTP ERROR] Failed to send email to {to_addr}: {exc}")
        return False


def generate_csrf_token() -> str:
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


app.jinja_env.globals["csrf_token"] = generate_csrf_token


@app.before_request
def validate_csrf():
    if request.method == "POST":
        token = session.get("_csrf_token")
        form_token = request.form.get("csrf_token")
        if not token or not form_token or not secrets.compare_digest(token, form_token):
            abort(403, description="Invalid or expired security token. Please refresh and try again.")


def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect(url_for("login"))
        return f(*args, **kwargs)

    return decorated


def roles_required(*allowed_roles):
    def wrapper(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if "user_id" not in session:
                return redirect(url_for("login"))
            if session.get("role") not in allowed_roles:
                abort(403)
            return f(*args, **kwargs)

        return decorated

    return wrapper


def is_strong_password(pw: str) -> bool:
    return (
        len(pw) >= 8
        and bool(re.search(r"[A-Z]", pw))
        and bool(re.search(r"[a-z]", pw))
        and bool(re.search(r"\d", pw))
        and bool(re.search(r"[^A-Za-z0-9]", pw))
    )


def format_duration(minutes: int) -> str:
    h, m = divmod(max(0, int(minutes)), 60)
    return f"{h:02d}h {m:02d}m"


def count_working_days(start_d: date, end_d: date, holiday_dates: set) -> int:
    days = 0
    cur = start_d
    while cur <= end_d:
        if cur.weekday() < 5 and cur not in holiday_dates:
            days += 1
        cur += timedelta(days=1)
    return days


def get_approver_hint(user: dict, cur) -> str:
    role = user["role"]
    if role == "admin":
        return "Self-approved automatically (Company Owner)"
    if role == "hr":
        return "Reviewed by Admin (Company Owner)"
    if role == "manager":
        return "Reviewed by HR or Admin"
    if user.get("manager_id"):
        cur.execute("SELECT full_name FROM users WHERE id = %s", (user["manager_id"],))
        mgr = cur.fetchone()
        if mgr:
            return f"Reviewed by {mgr['full_name']} (Reporting Manager)"
    return "Reviewed by HR or Admin"


def render_page(view: str, **kwargs):
    msg = session.pop("flash_msg", None)
    ok = session.pop("flash_ok", True)
    return render_template(
        "index.html",
        brand=BRAND_NAME,
        otp_expire_minutes=OTP_EXPIRE_MINUTES,
        view=view,
        msg=msg,
        ok=ok,
        **kwargs,
    )


def set_flash(message: str, ok: bool = True):
    session["flash_msg"] = message
    session["flash_ok"] = ok


@app.route("/health")
def health():
    try:
        db = get_db()
        db.close()
        return {"status": "ok", "app": BRAND_NAME}, 200
    except Exception as exc:
        return {"status": "error", "detail": str(exc)}, 500


@app.route("/login", methods=["GET", "POST"])
def login():
    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":
        role = request.form.get("role", "").strip().lower()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db()
        cur = db.cursor(dictionary=True)
        try:
            cur.execute(
                "SELECT * FROM users WHERE email = %s AND role = %s AND is_active = 1",
                (email, role),
            )
            user = cur.fetchone()
            if not user or not verify_and_upgrade_password(cur, db, user, password):
                set_flash("Invalid role, email, or password.", ok=False)
                return redirect(url_for("login"))

            cur.execute(
                "SELECT id FROM login_otps WHERE user_id = %s AND expires_at > %s LIMIT 1",
                (user["id"], now_local() + timedelta(minutes=OTP_EXPIRE_MINUTES) - timedelta(seconds=30)),
            )
            if cur.fetchone():
                session["pending_user_id"] = user["id"]
                session["pending_email"] = user["email"]
                return redirect(url_for("verify"))

            otp = f"{secrets.randbelow(1000000):06d}"
            otp_hash = hashlib.sha256(otp.encode()).hexdigest()
            expires = now_local() + timedelta(minutes=OTP_EXPIRE_MINUTES)

            cur.execute("DELETE FROM login_otps WHERE user_id = %s", (user["id"],))
            cur.execute(
                "INSERT INTO login_otps (user_id, otp_hash, expires_at) VALUES (%s, %s, %s)",
                (user["id"], otp_hash, expires),
            )
            db.commit()

            sent = send_email(
                user["email"],
                f"{BRAND_NAME} Sign-In Verification Code: {otp}",
                (
                    f"Hello {user['full_name']},\n\n"
                    f"Your {BRAND_NAME} verification code is: {otp}\n"
                    f"This code expires in {OTP_EXPIRE_MINUTES} minutes.\n\n"
                    f"If you did not request this sign-in, please change your password immediately.\n\n"
                    f"— {BRAND_NAME} Workforce Operations"
                ),
            )
            if not sent:
                set_flash("Could not send verification email. Please check SMTP configuration.", ok=False)
                return redirect(url_for("login"))

            session["pending_user_id"] = user["id"]
            session["pending_email"] = user["email"]
            return redirect(url_for("verify"))
        except Exception as exc:
            print(f"[LOGIN ERROR] {exc}")
            set_flash("Sign-in error occurred. Please check server logs.", ok=False)
            return redirect(url_for("login"))
        finally:
            cur.close()
            db.close()

    return render_page("login")


@app.route("/verify", methods=["GET", "POST"])
def verify():
    if "user_id" in session:
        return redirect(url_for("dashboard"))
    if "pending_user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        code = request.form.get("code", "").strip()
        uid = session["pending_user_id"]

        db = get_db()
        cur = db.cursor(dictionary=True)
        try:
            cur.execute(
                "SELECT * FROM login_otps WHERE user_id = %s ORDER BY id DESC LIMIT 1",
                (uid,),
            )
            row = cur.fetchone()
            code_hash = hashlib.sha256(code.encode()).hexdigest()

            if not row or row["expires_at"] < now_local() or not secrets.compare_digest(row["otp_hash"], code_hash):
                set_flash("Invalid or expired 6-digit verification code.", ok=False)
                return redirect(url_for("verify"))

            cur.execute("DELETE FROM login_otps WHERE user_id = %s", (uid,))
            cur.execute("SELECT * FROM users WHERE id = %s AND is_active = 1", (uid,))
            user = cur.fetchone()
            db.commit()

            if not user:
                session.clear()
                set_flash("Account is inactive.", ok=False)
                return redirect(url_for("login"))

            session.pop("pending_user_id", None)
            session.pop("pending_email", None)
            session.permanent = True
            session["user_id"] = user["id"]
            session["role"] = user["role"]
            return redirect(url_for("dashboard"))
        finally:
            cur.close()
            db.close()

    return render_page("verify", pending_email=session.get("pending_email"))


@app.route("/forgot", methods=["GET", "POST"])
def forgot():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        db = get_db()
        cur = db.cursor(dictionary=True)
        try:
            cur.execute("SELECT id, full_name, email FROM users WHERE email = %s AND is_active = 1", (email,))
            user = cur.fetchone()
            if user:
                raw_token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(raw_token.encode()).hexdigest()
                expires = now_local() + timedelta(minutes=15)

                cur.execute("DELETE FROM password_resets WHERE user_id = %s", (user["id"],))
                cur.execute(
                    "INSERT INTO password_resets (user_id, token_hash, expires_at) VALUES (%s, %s, %s)",
                    (user["id"], token_hash, expires),
                )
                db.commit()

                base_url = os.getenv("BASE_URL", "").rstrip("/")
                reset_path = url_for("reset_password", token=raw_token)
                reset_link = f"{base_url}{reset_path}" if base_url else url_for("reset_password", token=raw_token, _external=True)

                send_email(
                    user["email"],
                    f"{BRAND_NAME} Password Reset Request",
                    (
                        f"Hello {user['full_name']},\n\n"
                        f"Use the link below to reset your {BRAND_NAME} password (valid for 15 minutes):\n"
                        f"{reset_link}\n\n"
                        f"If you did not request a password reset, you can safely ignore this message.\n\n"
                        f"— {BRAND_NAME} Workforce Operations"
                    ),
                )
        finally:
            cur.close()
            db.close()

        set_flash("If that email is registered, a password reset link has been sent.", ok=True)
        return redirect(url_for("login"))

    return render_page("forgot")


@app.route("/reset/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            "SELECT * FROM password_resets WHERE token_hash = %s AND used = 0 AND expires_at > %s",
            (token_hash, now_local()),
        )
        reset_row = cur.fetchone()
        if not reset_row:
            return render_page("reset", expired=True)

        if request.method == "POST":
            new_pw = request.form.get("new", "")
            confirm_pw = request.form.get("confirm", "")
            if new_pw != confirm_pw:
                set_flash("Passwords do not match.", ok=False)
                return redirect(url_for("reset_password", token=token))
            if not is_strong_password(new_pw):
                set_flash("Password must be 8+ chars with uppercase, lowercase, number, and symbol.", ok=False)
                return redirect(url_for("reset_password", token=token))

            cur.execute(
                "UPDATE users SET password_hash = %s WHERE id = %s",
                (hash_password(new_pw), reset_row["user_id"]),
            )
            cur.execute("UPDATE password_resets SET used = 1 WHERE id = %s", (reset_row["id"],))
            db.commit()
            set_flash("Password updated successfully. Please sign in.", ok=True)
            return redirect(url_for("login"))

        return render_page("reset", expired=False)
    finally:
        cur.close()
        db.close()


@app.route("/logout", methods=["POST"])
@login_required
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/")
@login_required
def dashboard():
    uid = session["user_id"]
    today = today_local()
    now = now_local()

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
        user = cur.fetchone()
        if not user or not user["is_active"]:
            session.clear()
            return redirect(url_for("login"))

        cur.execute(
            "SELECT * FROM attendance WHERE user_id = %s AND work_date = %s",
            (uid, today),
        )
        att_row = cur.fetchone()
        today_att = None
        progress_pct = 0

        if att_row:
            in_dt = att_row["check_in"]
            out_dt = att_row["check_out"]
            end_ref = out_dt or now
            worked_mins = max(0, int((end_ref - in_dt).total_seconds() // 60))
            progress_pct = min(100, round((worked_mins / SHIFT_TARGET_MINS) * 100, 1))
            in_dt_aware = in_dt.replace(tzinfo=APP_TZ)
            today_att = {
                "in_time": in_dt.strftime("%I:%M %p"),
                "out_time": out_dt.strftime("%I:%M %p") if out_dt else None,
                "status": att_row["status"],
                "checkin_iso": in_dt_aware.isoformat(),
                "worked_str": format_duration(worked_mins),
            }

        cur.execute(
            """
            SELECT lt.id, lt.name, lt.yearly_quota,
                   COALESCE(SUM(CASE WHEN lr.status = 'approved' THEN lr.days ELSE 0 END), 0) AS used_days
            FROM leave_types lt
            LEFT JOIN leave_requests lr
              ON lr.leave_type_id = lt.id
             AND lr.user_id = %s
             AND YEAR(lr.start_date) = %s
            GROUP BY lt.id, lt.name, lt.yearly_quota
            ORDER BY lt.id
            """,
            (uid, today.year),
        )
        balances = []
        for b in cur.fetchall():
            rem = max(0, int(b["yearly_quota"]) - int(b["used_days"]))
            balances.append({
                "id": b["id"],
                "name": b["name"],
                "yearly_quota": int(b["yearly_quota"]),
                "remaining": rem,
            })

        cur.execute(
            """
            SELECT lr.*, lt.name AS leave_type
            FROM leave_requests lr
            JOIN leave_types lt ON lt.id = lr.leave_type_id
            WHERE lr.user_id = %s
            ORDER BY lr.created_at DESC
            LIMIT 15
            """,
            (uid,),
        )
        my_leaves = cur.fetchall()

        pending_leaves = []
        if user["role"] == "manager":
            cur.execute(
                """
                SELECT lr.*, u.full_name, u.role, lt.name AS leave_type
                FROM leave_requests lr
                JOIN users u ON u.id = lr.user_id
                JOIN leave_types lt ON lt.id = lr.leave_type_id
                WHERE lr.status = 'pending' AND u.manager_id = %s AND u.role = 'employee'
                ORDER BY lr.created_at ASC
                """,
                (uid,),
            )
            pending_leaves = cur.fetchall()
        elif user["role"] == "hr":
            cur.execute(
                """
                SELECT lr.*, u.full_name, u.role, lt.name AS leave_type
                FROM leave_requests lr
                JOIN users u ON u.id = lr.user_id
                JOIN leave_types lt ON lt.id = lr.leave_type_id
                WHERE lr.status = 'pending' AND u.role IN ('employee', 'manager') AND u.id != %s
                ORDER BY lr.created_at ASC
                """,
                (uid,),
            )
            pending_leaves = cur.fetchall()
        elif user["role"] == "admin":
            cur.execute(
                """
                SELECT lr.*, u.full_name, u.role, lt.name AS leave_type
                FROM leave_requests lr
                JOIN users u ON u.id = lr.user_id
                JOIN leave_types lt ON lt.id = lr.leave_type_id
                WHERE lr.status = 'pending' AND u.id != %s
                ORDER BY lr.created_at ASC
                """,
                (uid,),
            )
            pending_leaves = cur.fetchall()

        for p in pending_leaves:
            p["role_display"] = ROLE_LABELS.get(p["role"], p["role"].title())

        next_week = today + timedelta(days=7)
        cur.execute(
            """
            SELECT lr.start_date, lr.end_date, u.full_name, u.role, d.name AS dept, lt.name AS leave_type
            FROM leave_requests lr
            JOIN users u ON u.id = lr.user_id
            LEFT JOIN departments d ON d.id = u.department_id
            JOIN leave_types lt ON lt.id = lr.leave_type_id
            WHERE lr.status = 'approved' AND lr.end_date >= %s AND lr.start_date <= %s
            ORDER BY lr.start_date ASC
            """,
            (today, next_week),
        )
        whos_out = []
        for w in cur.fetchall():
            w["role_display"] = ROLE_LABELS.get(w["role"], w["role"].title())
            w["is_today"] = w["start_date"] <= today <= w["end_date"]
            whos_out.append(w)

        cur.execute(
            "SELECT * FROM holidays WHERE holiday_date >= %s ORDER BY holiday_date ASC LIMIT 6",
            (today,),
        )
        holidays = cur.fetchall()

        cur.execute(
            """
            SELECT * FROM attendance
            WHERE user_id = %s
            ORDER BY work_date DESC
            LIMIT 14
            """,
            (uid,),
        )
        my_logs = []
        for r in cur.fetchall():
            in_dt = r["check_in"]
            out_dt = r["check_out"]
            dur = format_duration(int(((out_dt or now) - in_dt).total_seconds() // 60))
            my_logs.append({
                "work_date": r["work_date"],
                "in_time": in_dt.strftime("%I:%M %p"),
                "out_time": out_dt.strftime("%I:%M %p") if out_dt else None,
                "duration": dur,
                "status": r["status"],
            })

        team_logs = []
        if user["role"] in ("admin", "hr"):
            cur.execute(
                """
                SELECT u.full_name, u.role, d.name AS dept, a.check_in, a.check_out, a.status
                FROM users u
                LEFT JOIN departments d ON d.id = u.department_id
                LEFT JOIN attendance a ON a.user_id = u.id AND a.work_date = %s
                WHERE u.is_active = 1
                ORDER BY u.full_name ASC
                """,
                (today,),
            )
            for t in cur.fetchall():
                team_logs.append({
                    "full_name": t["full_name"],
                    "role_display": ROLE_LABELS.get(t["role"], t["role"].title()),
                    "dept": t["dept"],
                    "in_time": t["check_in"].strftime("%I:%M %p") if t["check_in"] else None,
                    "out_time": t["check_out"].strftime("%I:%M %p") if t["check_out"] else None,
                    "status": t["status"] or "absent",
                })
        elif user["role"] == "manager":
            cur.execute(
                """
                SELECT u.full_name, u.role, d.name AS dept, a.check_in, a.check_out, a.status
                FROM users u
                LEFT JOIN departments d ON d.id = u.department_id
                LEFT JOIN attendance a ON a.user_id = u.id AND a.work_date = %s
                WHERE u.is_active = 1 AND u.manager_id = %s
                ORDER BY u.full_name ASC
                """,
                (today, uid),
            )
            for t in cur.fetchall():
                team_logs.append({
                    "full_name": t["full_name"],
                    "role_display": ROLE_LABELS.get(t["role"], t["role"].title()),
                    "dept": t["dept"],
                    "in_time": t["check_in"].strftime("%I:%M %p") if t["check_in"] else None,
                    "out_time": t["check_out"].strftime("%I:%M %p") if t["check_out"] else None,
                    "status": t["status"] or "absent",
                })

        return render_page(
            "dashboard",
            user=user,
            display_role=ROLE_LABELS.get(user["role"], user["role"].title()),
            today_str=today.strftime("%A, %d %B %Y"),
            today_year=today.year,
            today_att=today_att,
            progress_pct=progress_pct,
            office_start=OFFICE_START.strftime("%H:%M:%S"),
            shift_target_mins=SHIFT_TARGET_MINS,
            approver_hint=get_approver_hint(user, cur),
            balances=balances,
            my_leaves=my_leaves,
            pending_leaves=pending_leaves,
            whos_out=whos_out,
            holidays=holidays,
            my_logs=my_logs,
            team_logs=team_logs,
        )
    finally:
        cur.close()
        db.close()


@app.route("/attendance/punch", methods=["POST"])
@login_required
def punch():
    uid = session["user_id"]
    action = request.form.get("action")
    today = today_local()
    now = now_local()

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM attendance WHERE user_id = %s AND work_date = %s", (uid, today))
        row = cur.fetchone()

        if action == "in":
            if row:
                set_flash("You have already checked in today.", ok=False)
            else:
                status = "late" if now.time() > OFFICE_START else "present"
                cur.execute(
                    "INSERT INTO attendance (user_id, work_date, check_in, status) VALUES (%s, %s, %s, %s)",
                    (uid, today, now, status),
                )
                db.commit()
                set_flash(f"Checked in at {now.strftime('%I:%M %p')} ({status.title()}).", ok=True)

        elif action == "out":
            if not row:
                set_flash("You must check in before checking out.", ok=False)
            elif row["check_out"]:
                set_flash("You have already checked out today.", ok=False)
            else:
                cur.execute(
                    "UPDATE attendance SET check_out = %s WHERE id = %s",
                    (now, row["id"]),
                )
                db.commit()
                set_flash(f"Checked out at {now.strftime('%I:%M %p')}.", ok=True)
    finally:
        cur.close()
        db.close()

    return redirect(url_for("dashboard"))


@app.route("/leave/apply", methods=["POST"])
@login_required
def apply_leave():
    uid = session["user_id"]
    role = session["role"]
    leave_type_id = request.form.get("leave_type_id", type=int)
    start_str = request.form.get("start_date", "")
    end_str = request.form.get("end_date", "")
    reason = request.form.get("reason", "").strip()

    try:
        start_d = date.fromisoformat(start_str)
        end_d = date.fromisoformat(end_str)
    except ValueError:
        set_flash("Please enter valid start and end dates.", ok=False)
        return redirect(url_for("dashboard"))

    if end_d < start_d or not reason or not leave_type_id:
        set_flash("End date cannot precede start date and reason is required.", ok=False)
        return redirect(url_for("dashboard"))

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT holiday_date FROM holidays")
        holiday_dates = {r["holiday_date"] for r in cur.fetchall()}
        days = count_working_days(start_d, end_d, holiday_dates)

        if days <= 0:
            set_flash("Selected range contains only weekends or company holidays.", ok=False)
            return redirect(url_for("dashboard"))

        cur.execute(
            """
            SELECT id FROM leave_requests
            WHERE user_id = %s AND status IN ('pending', 'approved')
              AND start_date <= %s AND end_date >= %s
            """,
            (uid, end_d, start_d),
        )
        if cur.fetchone():
            set_flash("You already have an active or pending leave overlapping these dates.", ok=False)
            return redirect(url_for("dashboard"))

        cur.execute("SELECT name, yearly_quota FROM leave_types WHERE id = %s", (leave_type_id,))
        lt = cur.fetchone()
        if not lt:
            set_flash("Invalid leave type.", ok=False)
            return redirect(url_for("dashboard"))

        cur.execute(
            """
            SELECT COALESCE(SUM(days), 0) AS used
            FROM leave_requests
            WHERE user_id = %s AND leave_type_id = %s AND status = 'approved' AND YEAR(start_date) = %s
            """,
            (uid, leave_type_id, start_d.year),
        )
        used = int(cur.fetchone()["used"])
        remaining = int(lt["yearly_quota"]) - used
        if days > remaining:
            set_flash(f"Insufficient {lt['name']} balance ({remaining} days left, {days} requested).", ok=False)
            return redirect(url_for("dashboard"))

        if role == "admin":
            cur.execute(
                """
                INSERT INTO leave_requests
                  (user_id, leave_type_id, start_date, end_date, days, reason, status, reviewed_by, reviewed_at)
                VALUES (%s, %s, %s, %s, %s, %s, 'approved', %s, %s)
                """,
                (uid, leave_type_id, start_d, end_d, days, reason, uid, now_local()),
            )
            db.commit()
            set_flash(f"Admin leave logged and self-approved ({days} working day(s)).", ok=True)
        else:
            cur.execute(
                """
                INSERT INTO leave_requests (user_id, leave_type_id, start_date, end_date, days, reason, status)
                VALUES (%s, %s, %s, %s, %s, %s, 'pending')
                """,
                (uid, leave_type_id, start_d, end_d, days, reason),
            )
            db.commit()
            set_flash(f"Leave request submitted for {days} working day(s).", ok=True)
    finally:
        cur.close()
        db.close()

    return redirect(url_for("dashboard"))


@app.route("/leave/<int:leave_id>/review", methods=["POST"])
@roles_required("manager", "hr", "admin")
def review_leave(leave_id: int):
    uid = session["user_id"]
    reviewer_role = session["role"]
    decision = request.form.get("decision")

    if decision not in ("approved", "rejected"):
        abort(400)

    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            """
            SELECT lr.*, u.role AS applicant_role, u.manager_id
            FROM leave_requests lr
            JOIN users u ON u.id = lr.user_id
            WHERE lr.id = %s AND lr.status = 'pending'
            """,
            (leave_id,),
        )
        lr = cur.fetchone()
        if not lr or lr["user_id"] == uid:
            set_flash("Leave request not found or already processed.", ok=False)
            return redirect(url_for("dashboard"))

        allowed = (
            (reviewer_role == "admin")
            or (reviewer_role == "hr" and lr["applicant_role"] in ("employee", "manager"))
            or (reviewer_role == "manager" and lr["applicant_role"] == "employee" and lr["manager_id"] == uid)
        )
        if not allowed:
            abort(403)

        cur.execute(
            "UPDATE leave_requests SET status = %s, reviewed_by = %s, reviewed_at = %s WHERE id = %s",
            (decision, uid, now_local(), leave_id),
        )
        db.commit()
        set_flash(f"Leave request {decision}.", ok=True)
    finally:
        cur.close()
        db.close()

    return redirect(url_for("dashboard"))


@app.route("/leave/<int:leave_id>/cancel", methods=["POST"])
@login_required
def cancel_leave(leave_id: int):
    uid = session["user_id"]
    db = get_db()
    cur = db.cursor()
    try:
        cur.execute(
            "UPDATE leave_requests SET status = 'cancelled' WHERE id = %s AND user_id = %s AND status = 'pending'",
            (leave_id, uid),
        )
        db.commit()
        set_flash("Leave request cancelled.", ok=True)
    finally:
        cur.close()
        db.close()

    return redirect(url_for("dashboard"))


@app.route("/employees", methods=["GET", "POST"])
@roles_required("admin")
def add_employee():
    uid = session["user_id"]
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
        user = cur.fetchone()

        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            dob = request.form.get("dob", "").strip()
            dept_id = request.form.get("department") or None
            role = request.form.get("role", "employee")
            mgr_id = request.form.get("manager") or None

            if role not in ("employee", "manager", "hr"):
                set_flash("Only one Admin (Owner) account is permitted.", ok=False)
                return redirect(url_for("add_employee"))

            temp_pw = dob if dob else secrets.token_urlsafe(8)
            pw_guide = (
                f"Temporary Password: {temp_pw}\n"
                f"Password Format: Enter your Date of Birth in YYYY-MM-DD format with hyphens (e.g. 2002-05-14, not DD/MM/YYYY)."
                if dob
                else f"Temporary Password: {temp_pw}"
            )

            try:
                cur.execute(
                    """
                    INSERT INTO users (full_name, email, password_hash, role, department_id, manager_id, dob, is_active)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, 1)
                    """,
                    (name, email, hash_password(temp_pw), role, dept_id, mgr_id, dob or None),
                )
                db.commit()
                send_email(
                    email,
                    f"Welcome to {BRAND_NAME} — Your Account Details",
                    (
                        f"Hello {name},\n\n"
                        f"Your {BRAND_NAME} account has been created.\n"
                        f"Role: {ROLE_LABELS.get(role, role.title())}\n"
                        f"Email: {email}\n"
                        f"{pw_guide}\n\n"
                        f"How to sign in:\n"
                        f"1. Open the {BRAND_NAME} sign-in page, select your Workspace Role, and enter your Work Email.\n"
                        f"2. Enter the Temporary Password exactly as shown above.\n"
                        f"3. Enter the 6-digit OTP sent to your email, then update your password under Security & Password.\n\n"
                        f"— {BRAND_NAME} Workforce Operations"
                    ),
                )
                set_flash(f"Account created for {name} (Initial password: {temp_pw}).", ok=True)
                return redirect(url_for("manage_employees"))
            except mysql.connector.IntegrityError:
                db.rollback()
                set_flash("An account with that email address already exists.", ok=False)

        cur.execute("SELECT * FROM departments ORDER BY name")
        departments = cur.fetchall()
        cur.execute("SELECT id, full_name FROM users WHERE role = 'manager' AND is_active = 1 ORDER BY full_name")
        managers = cur.fetchall()

        return render_page(
            "add_employee",
            user=user,
            display_role=ROLE_LABELS.get(user["role"]),
            departments=departments,
            managers=managers,
        )
    finally:
        cur.close()
        db.close()


@app.route("/employees/manage", methods=["GET", "POST"])
@roles_required("admin")
def manage_employees():
    uid = session["user_id"]
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
        user = cur.fetchone()

        if request.method == "POST":
            target_id = request.form.get("user_id", type=int)
            role = request.form.get("role", "employee")
            dept_id = request.form.get("department_id") or None
            mgr_id = request.form.get("manager_id") or None
            is_active = 1 if request.form.get("is_active") == "1" else 0

            if role not in ("employee", "manager", "hr"):
                set_flash("Invalid role selection.", ok=False)
                return redirect(url_for("manage_employees"))

            cur.execute(
                """
                UPDATE users
                SET role = %s, department_id = %s, manager_id = %s, is_active = %s
                WHERE id = %s AND role != 'admin'
                """,
                (role, dept_id, mgr_id, is_active, target_id),
            )
            db.commit()
            set_flash("Staff record updated.", ok=True)
            return redirect(url_for("manage_employees"))

        cur.execute("SELECT * FROM users ORDER BY FIELD(role, 'admin', 'hr', 'manager', 'employee'), full_name")
        staff = cur.fetchall()
        cur.execute("SELECT * FROM departments ORDER BY name")
        departments = cur.fetchall()
        cur.execute("SELECT id, full_name FROM users WHERE role = 'manager' AND is_active = 1 ORDER BY full_name")
        managers = cur.fetchall()

        return render_page(
            "manage_employees",
            user=user,
            display_role=ROLE_LABELS.get(user["role"]),
            staff=staff,
            departments=departments,
            managers=managers,
        )
    finally:
        cur.close()
        db.close()


@app.route("/holidays", methods=["GET", "POST"])
@roles_required("admin")
def holidays():
    uid = session["user_id"]
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
        user = cur.fetchone()

        if request.method == "POST":
            action = request.form.get("action")
            if action == "add":
                h_date = request.form.get("holiday_date")
                h_name = request.form.get("name", "").strip()
                if h_date and h_name:
                    cur.execute(
                        "INSERT IGNORE INTO holidays (holiday_date, name) VALUES (%s, %s)",
                        (h_date, h_name),
                    )
                    db.commit()
                    set_flash(f"Added holiday: {h_name}.", ok=True)
            elif action == "delete":
                h_id = request.form.get("id", type=int)
                cur.execute("DELETE FROM holidays WHERE id = %s", (h_id,))
                db.commit()
                set_flash("Holiday removed.", ok=True)
            return redirect(url_for("holidays"))

        cur.execute("SELECT * FROM holidays ORDER BY holiday_date ASC")
        holiday_list = cur.fetchall()

        return render_page(
            "holidays",
            user=user,
            display_role=ROLE_LABELS.get(user["role"]),
            holidays=holiday_list,
        )
    finally:
        cur.close()
        db.close()


@app.route("/reports/export.csv")
@roles_required("admin", "hr")
def export_csv():
    today = today_local()
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute(
            """
            SELECT u.full_name, u.email, u.role, d.name AS department,
            a.work_date, a.check_in, a.check_out, a.status
            FROM attendance a
            JOIN users u ON u.id = a.user_id
            LEFT JOIN departments d ON d.id = u.department_id
            WHERE YEAR(a.work_date) = %s AND MONTH(a.work_date) = %s
            ORDER BY a.work_date DESC, u.full_name ASC
            """,
            (today.year, today.month),
        )
        rows = cur.fetchall()

        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(["Name", "Email", "Role", "Department", "Date", "Check In", "Check Out", "Status"])
        for r in rows:
            writer.writerow([
                r["full_name"],
                r["email"],
                ROLE_LABELS.get(r["role"], r["role"]),
                r["department"] or "",
                r["work_date"],
                r["check_in"].strftime("%H:%M:%S") if r["check_in"] else "",
                r["check_out"].strftime("%H:%M:%S") if r["check_out"] else "",
                r["status"],
            ])

        filename = f"shiftflow_attendance_{today.strftime('%Y_%m')}.csv"
        return Response(
            buf.getvalue(),
            mimetype="text/csv",
            headers={"Content-Disposition": f"attachment; filename={filename}"},
        )
    finally:
        cur.close()
        db.close()


@app.route("/change-password", methods=["GET", "POST"])
@login_required
def change_password():
    uid = session["user_id"]
    db = get_db()
    cur = db.cursor(dictionary=True)
    try:
        cur.execute("SELECT * FROM users WHERE id = %s", (uid,))
        user = cur.fetchone()

        if request.method == "POST":
            cur_pw = request.form.get("current", "")
            new_pw = request.form.get("new", "")
            confirm_pw = request.form.get("confirm", "")

            if not verify_and_upgrade_password(cur, db, user, cur_pw):
                set_flash("Current password is incorrect.", ok=False)
            elif new_pw != confirm_pw:
                set_flash("New passwords do not match.", ok=False)
            elif not is_strong_password(new_pw):
                set_flash("Password must be 8+ chars with uppercase, lowercase, number, and symbol.", ok=False)
            else:
                cur.execute(
                    "UPDATE users SET password_hash = %s WHERE id = %s",
                    (hash_password(new_pw), uid),
                )
                db.commit()
                set_flash("Password updated successfully.", ok=True)
                return redirect(url_for("dashboard"))

        return render_page(
            "change_password",
            user=user,
            display_role=ROLE_LABELS.get(user["role"]),
        )
    finally:
        cur.close()
        db.close()


if not os.getenv("VERCEL"):
    try:
        init_db()
    except Exception as startup_err:
        print(f"[DB INIT WARNING] {startup_err}")


if __name__ == "__main__":
    app.run(
        debug=os.getenv("FLASK_DEBUG", "0") == "1",
        host="0.0.0.0",
        port=int(os.getenv("PORT", "5000")),
        threaded=True,
    )