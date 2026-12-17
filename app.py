"""CyberNova Solutions - IKB31703 Ethical Lab (Option 3: Code of Ethics in Action).

Dummy data only. Local educational simulation covering:
- Demo 1 (ACM 2.9): Hardcoded password vs environment variable + hmac.compare_digest
- Demo 2 (ACM 1.6): Raw sensitive logging vs masked logging (password never logged)
- Demo 3 (ACM 1.3, 1.6 & PDPA 2010): Excessive collection vs data minimisation + consent
"""
from contextlib import closing
from datetime import datetime
import hmac
import os
from pathlib import Path
import re
import secrets
import sqlite3

from flask import (
    Flask,
    flash,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32)

BASE_DIR = Path(__file__).resolve().parent
DB_PATH = BASE_DIR / "cybernova.db"
BAD_LOG = BASE_DIR / "bad.log"
GOOD_LOG = BASE_DIR / "good.log"
SOURCE_PATH = Path(__file__).resolve()

# Intentionally hardcoded ONLY for Demo 1 (Unethical mode) so /attacker can detect it.
UNETHICAL_ADMIN_PASSWORD = "Admin@123"

PERSONAL_FIELDS = ["name", "ic", "phone", "address", "email"]
NEEDED_FIELDS = ["customer_id", "purchases"]
MARKETING_PURPOSE = "to recommend products based on your past purchases"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def seed_users(conn):
    users = [
        (
            "CUST-001",
            "Siti Demo",
            "000000-00-5678",
            "000-0000000",
            "1, Jalan Contoh",
            "siti.demo@example.com",
            generate_password_hash("SitiPass123"),
            "keyboard, mouse",
        ),
        (
            "CUST-002",
            "Ali Demo",
            "000000-00-1234",
            "010-1234567",
            "2, Jalan Contoh",
            "ali.demo@example.com",
            generate_password_hash("MyPass123"),
            "laptop stand, usb hub",
        ),
    ]
    conn.executemany(
        """
        INSERT INTO users
            (customer_id, name, ic, phone, address, email, password_hash, purchases)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        users,
    )


def ensure_log_files():
    for path in (BAD_LOG, GOOD_LOG):
        if not path.exists():
            path.write_text("", encoding="utf-8")


def init_db():
    ensure_log_files()
    with closing(get_db()) as conn:
        with conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id TEXT UNIQUE NOT NULL,
                    name TEXT NOT NULL,
                    ic TEXT NOT NULL,
                    phone TEXT NOT NULL DEFAULT '',
                    address TEXT NOT NULL DEFAULT '',
                    email TEXT UNIQUE NOT NULL,
                    password_hash TEXT NOT NULL,
                    purchases TEXT NOT NULL DEFAULT 'keyboard, mouse',
                    created_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS marketing_unethical (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    ic TEXT NOT NULL,
                    phone TEXT NOT NULL,
                    address TEXT NOT NULL,
                    email TEXT NOT NULL,
                    purchases TEXT NOT NULL,
                    saved_at TEXT DEFAULT CURRENT_TIMESTAMP
                );

                CREATE TABLE IF NOT EXISTS marketing_ethical (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    customer_id TEXT NOT NULL,
                    purchases TEXT NOT NULL,
                    consent_given INTEGER NOT NULL DEFAULT 1,
                    saved_at TEXT DEFAULT CURRENT_TIMESTAMP
                );
                """
            )
            count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if count == 0:
                seed_users(conn)


def get_mode():
    arg_mode = request.args.get("mode")
    if arg_mode in ("unethical", "ethical"):
        session["mode"] = arg_mode
    return session.get("mode", "unethical")


def resolve_form_mode(fallback):
    form_mode = request.form.get("mode", fallback)
    if form_mode in ("unethical", "ethical"):
        session["mode"] = form_mode
        return form_mode
    return fallback


def safe_next_url(raw_next):
    if raw_next and raw_next.startswith("/") and not raw_next.startswith("//"):
        return raw_next
    return url_for("overview")


def mask_ic(ic):
    ic = (ic or "").strip()
    if len(ic) >= 4:
        return "******-**-" + ic[-4:]
    return "****"


def mask_email(email):
    email = (email or "").strip()
    if "@" not in email:
        return "***"
    name, domain = email.split("@", 1)
    first = name[0] if name else ""
    return f"{first}***@{domain}"


def append_log(path, message):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with path.open("a", encoding="utf-8") as fh:
        fh.write(f"{ts} | INFO | {message}\n")


def read_log_lines(path):
    if not path.exists():
        return []
    return [line for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def get_current_user():
    uid = session.get("user_id")
    if not uid:
        return None
    with closing(get_db()) as conn:
        return conn.execute(
            "SELECT id, customer_id, name, ic, phone, address, email, purchases FROM users WHERE id = ?",
            (uid,),
        ).fetchone()


def get_sidebar_stats():
    with closing(get_db()) as conn:
        users_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        mkt_unethical = conn.execute("SELECT COUNT(*) FROM marketing_unethical").fetchone()[0]
        mkt_ethical = conn.execute("SELECT COUNT(*) FROM marketing_ethical").fetchone()[0]
    return {
        "users_count": users_count,
        "bad_log_count": len(read_log_lines(BAD_LOG)),
        "good_log_count": len(read_log_lines(GOOD_LOG)),
        "mkt_unethical_count": mkt_unethical,
        "mkt_ethical_count": mkt_ethical,
        "env_set": bool(os.environ.get("ADMIN_PASSWORD")),
    }


@app.route("/")
def overview():
    return render_template(
        "portal.html",
        active_tab="overview",
        mode=get_mode(),
        stats=get_sidebar_stats(),
        current_user=get_current_user(),
    )


@app.route("/set-mode/<mode>")
def set_mode(mode):
    if mode in ("unethical", "ethical"):
        session["mode"] = mode
    return redirect(safe_next_url(request.args.get("next")))


@app.route("/demo1", methods=["GET", "POST"])
def demo1():
    mode = get_mode()
    result = None

    if request.method == "POST":
        mode = resolve_form_mode(mode)
        attempt = request.form.get("password", "")

        if mode == "unethical":
            ok = attempt == UNETHICAL_ADMIN_PASSWORD
            msg = (
                "Access granted — matched hardcoded password inside app.py."
                if ok
                else "Access denied."
            )
            result = {"ok": ok, "msg": msg}
        else:
            secret = os.environ.get("ADMIN_PASSWORD")
            if not secret:
                result = {
                    "ok": False,
                    "msg": (
                        "ADMIN_PASSWORD is not set. Stop server, run "
                        '$env:ADMIN_PASSWORD="<your-password>" in PowerShell, '
                        "then start python app.py again."
                    ),
                }
            elif hmac.compare_digest(attempt.encode("utf-8"), secret.encode("utf-8")):
                result = {
                    "ok": True,
                    "msg": "Access granted — verified from environment variable with hmac.compare_digest.",
                }
            else:
                result = {
                    "ok": False,
                    "msg": "Access denied — hardcoded password does not work in Ethical mode.",
                }

    return render_template(
        "portal.html",
        active_tab="demo1",
        mode=mode,
        stats=get_sidebar_stats(),
        current_user=get_current_user(),
        result=result,
    )


@app.route("/demo2", methods=["GET", "POST"])
def demo2():
    mode = get_mode()

    if request.method == "POST":
        mode = resolve_form_mode(mode)
        action = request.form.get("action", "")

        if action == "signup":
            name = request.form.get("name", "").strip()
            ic = request.form.get("ic", "").strip()
            phone = request.form.get("phone", "").strip()
            address = request.form.get("address", "").strip()
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")
            purchases = request.form.get("purchases", "").strip() or "keyboard, mouse"

            if not (name and ic and email and password):
                flash("Name, IC, email, and password are required.", "error")
                return redirect(url_for("demo2"))

            with closing(get_db()) as conn:
                with conn:
                    exists = conn.execute(
                        "SELECT id FROM users WHERE LOWER(email) = LOWER(?)", (email,)
                    ).fetchone()
                    if exists:
                        flash("Email already registered. Please log in instead.", "error")
                        return redirect(url_for("demo2"))

                    next_num = conn.execute(
                        "SELECT COALESCE(MAX(id), 0) + 1 FROM users"
                    ).fetchone()[0]
                    customer_id = f"CUST-{next_num:03d}"
                    cur = conn.execute(
                        """
                        INSERT INTO users
                            (customer_id, name, ic, phone, address, email, password_hash, purchases)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            customer_id,
                            name,
                            ic,
                            phone,
                            address,
                            email,
                            generate_password_hash(password),
                            purchases,
                        ),
                    )
                    session["user_id"] = cur.lastrowid

            if mode == "unethical":
                append_log(
                    BAD_LOG,
                    f"Signup name={name} ic={ic} email={email} password={password}",
                )
                flash(
                    f"Account {customer_id} created. WARNING: Raw data & password written to bad.log.",
                    "error",
                )
            else:
                append_log(
                    GOOD_LOG,
                    f"Signup ic={mask_ic(ic)} email={mask_email(email)} status=success",
                )
                flash(
                    f"Account {customer_id} created. Masked log written to good.log (no password logged).",
                    "success",
                )
            return redirect(url_for("demo2"))

        if action == "login":
            email = request.form.get("email", "").strip()
            password = request.form.get("password", "")

            with closing(get_db()) as conn:
                user = conn.execute(
                    "SELECT * FROM users WHERE LOWER(email) = LOWER(?)", (email,)
                ).fetchone()

            if user and check_password_hash(user["password_hash"], password):
                session["user_id"] = user["id"]
                if mode == "unethical":
                    append_log(
                        BAD_LOG,
                        f"Login name={user['name']} ic={user['ic']} email={user['email']} password={password}",
                    )
                    flash(
                        f"Logged in as {user['name']}. WARNING: Plaintext credentials written to bad.log.",
                        "error",
                    )
                else:
                    append_log(
                        GOOD_LOG,
                        f"Login ic={mask_ic(user['ic'])} email={mask_email(user['email'])} status=success",
                    )
                    flash(
                        f"Logged in as {user['name']}. Masked entry written to good.log.",
                        "success",
                    )
            else:
                if mode == "unethical":
                    append_log(
                        BAD_LOG,
                        f"Login_Failed email={email} password={password}",
                    )
                    flash(
                        "Invalid credentials. WARNING: Attempted password was still written to bad.log.",
                        "error",
                    )
                else:
                    append_log(
                        GOOD_LOG,
                        f"Login ic=N/A email={mask_email(email)} status=failed",
                    )
                    flash(
                        "Invalid credentials. Masked failure recorded in good.log (no password).",
                        "info",
                    )
            return redirect(url_for("demo2"))

    with closing(get_db()) as conn:
        users = conn.execute(
            "SELECT customer_id, name, email FROM users ORDER BY id ASC"
        ).fetchall()

    bad_recent = list(reversed(read_log_lines(BAD_LOG)[-8:]))
    good_recent = list(reversed(read_log_lines(GOOD_LOG)[-8:]))

    return render_template(
        "portal.html",
        active_tab="demo2",
        mode=mode,
        stats=get_sidebar_stats(),
        current_user=get_current_user(),
        users=users,
        bad_recent=bad_recent,
        good_recent=good_recent,
    )


@app.route("/logout", methods=["POST"])
def logout():
    session.pop("user_id", None)
    flash("Logged out.", "info")
    return redirect(url_for("demo2"))


@app.route("/demo3", methods=["GET", "POST"])
def demo3():
    mode = get_mode()
    current_user = get_current_user()

    if request.method == "POST":
        mode = resolve_form_mode(mode)
        customer_id = request.form.get("customer_id", "").strip()

        with closing(get_db()) as conn:
            customer = conn.execute(
                "SELECT customer_id, name, ic, phone, address, email, purchases FROM users WHERE customer_id = ?",
                (customer_id,),
            ).fetchone()

            if not customer:
                flash("Selected customer not found.", "error")
                return redirect(url_for("demo3"))

            with conn:
                if mode == "unethical":
                    conn.execute(
                        """
                        INSERT INTO marketing_unethical
                            (customer_id, name, ic, phone, address, email, purchases)
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            customer["customer_id"],
                            customer["name"],
                            customer["ic"],
                            customer["phone"],
                            customer["address"],
                            customer["email"],
                            customer["purchases"],
                        ),
                    )
                    flash(
                        f"Stored ALL 7 fields for {customer['customer_id']} (5 direct personal details) with NO notice or consent.",
                        "error",
                    )
                else:
                    consent = request.form.get("consent", "no")
                    if consent == "yes":
                        conn.execute(
                            """
                            INSERT INTO marketing_ethical (customer_id, purchases, consent_given)
                            VALUES (?, ?, 1)
                            """,
                            (customer["customer_id"], customer["purchases"]),
                        )
                        
                         flash(
                            f"Consent given. Stored ONLY customer_id and purchases for {customer['customer_id']} (0 personal details in the marketing table).",
                            "success",
                        )
                    else:
                        flash("No consent. Nothing is stored for marketing.", "info")

        return redirect(url_for("demo3", cust=customer_id))

    with closing(get_db()) as conn:
        users = conn.execute(
            "SELECT customer_id, name, ic, phone, address, email, purchases FROM users ORDER BY id ASC"
        ).fetchall()
        mkt_unethical = conn.execute(
            "SELECT * FROM marketing_unethical ORDER BY id DESC"
        ).fetchall()
        mkt_ethical = conn.execute(
            "SELECT * FROM marketing_ethical ORDER BY id DESC"
        ).fetchall()

    selected_id = request.args.get("cust") or (
        current_user["customer_id"] if current_user else (users[0]["customer_id"] if users else "")
    )
    selected_customer = next((u for u in users if u["customer_id"] == selected_id), users[0] if users else None)

    return render_template(
        "portal.html",
        active_tab="demo3",
        mode=mode,
        stats=get_sidebar_stats(),
        current_user=current_user,
        users=users,
        selected_customer=selected_customer,
        mkt_unethical=mkt_unethical,
        mkt_ethical=mkt_ethical,
        purpose=MARKETING_PURPOSE,
        needed_fields=NEEDED_FIELDS,
    )


@app.route("/attacker")
def attacker():
    focus = request.args.get("focus", "all")
    if focus not in ("all", "demo1", "demo2", "demo3"):
        focus = "all"

    # Demo 1: Scan real source file for hardcoded secret vs env secret
    source_text = SOURCE_PATH.read_text(encoding="utf-8")
    source_lines = source_text.splitlines()
    match = re.search(r'^UNETHICAL_ADMIN_PASSWORD = "([^"]+)"', source_text, re.MULTILINE)
    leaked_pw = match.group(1) if match else None

    snippet = []
    for idx, line in enumerate(source_lines, start=1):
        if line.startswith("UNETHICAL_ADMIN_PASSWORD = "):
            start = max(0, idx - 3)
            end = min(len(source_lines), idx + 2)
            for ln in range(start + 1, end + 1):
                snippet.append({"num": ln, "text": source_lines[ln - 1], "hit": ln == idx})
            break

    env_secret = os.environ.get("ADMIN_PASSWORD")
    env_configured = bool(env_secret)
    env_found_in_source = bool(env_secret and env_secret in source_text)

    # Demo 2: Inspect bad.log vs good.log
    bad_raw = read_log_lines(BAD_LOG)
    good_raw = read_log_lines(GOOD_LOG)
    bad_entries = []
    bad_stolen_pws = []
    for line in bad_raw:
        pw_match = re.search(r"password=(\S+)", line)
        if pw_match:
            bad_stolen_pws.append(pw_match.group(1))
        bad_entries.append({"text": line, "has_pw": bool(pw_match)})

    good_entries = []
    good_stolen_pws = []
    for line in good_raw:
        pw_match = re.search(r"password=(\S+)", line)
        if pw_match:
            good_stolen_pws.append(pw_match.group(1))
        good_entries.append({"text": line, "has_pw": bool(pw_match)})

    # Demo 3: Dump marketing tables from cybernova.db
    with closing(get_db()) as conn:
        mkt_unethical = conn.execute("SELECT * FROM marketing_unethical ORDER BY id DESC").fetchall()
        mkt_ethical = conn.execute("SELECT * FROM marketing_ethical ORDER BY id DESC").fetchall()

    total_unethical_leaks = 0
    for row in mkt_unethical:
        for field in PERSONAL_FIELDS:
            if row[field]:
                total_unethical_leaks += 1

    return render_template(
        "attacker.html",
        focus=focus,
        source_filename=SOURCE_PATH.name,
        db_filename=DB_PATH.name,
        leaked_pw=leaked_pw,
        snippet=snippet,
        env_configured=env_configured,
        env_found_in_source=env_found_in_source,
        bad_entries=bad_entries,
        good_entries=good_entries,
        bad_stolen_pws=bad_stolen_pws,
        good_stolen_pws=good_stolen_pws,
        mkt_unethical=mkt_unethical,
        mkt_ethical=mkt_ethical,
        personal_fields=PERSONAL_FIELDS,
        total_unethical_leaks=total_unethical_leaks,
    )


@app.route("/reset", methods=["POST"])
def reset():
    with closing(get_db()) as conn:
        with conn:
            conn.execute("DELETE FROM marketing_unethical")
            conn.execute("DELETE FROM marketing_ethical")
            conn.execute("DELETE FROM users")
            conn.execute(
                "DELETE FROM sqlite_sequence WHERE name IN ('users', 'marketing_unethical', 'marketing_ethical')"
            )
            seed_users(conn)

    BAD_LOG.write_text("", encoding="utf-8")
    GOOD_LOG.write_text("", encoding="utf-8")
    session.pop("user_id", None)
    flash("Demo data, logs, and marketing tables reset to clean state.", "info")
    return redirect(safe_next_url(request.form.get("next")))


init_db()

if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=False)
