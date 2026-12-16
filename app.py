import os
import re
import secrets
import sqlite3
import threading
import time
from datetime import datetime

from flask import Flask, jsonify, redirect, render_template, request, session, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
app.config["MAX_CONTENT_LENGTH"] = 600 * 1024
app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax")


@app.after_request
def security_headers(resp):
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; img-src 'self'; frame-ancestors 'none'")
    if request.path.startswith("/share/") or request.path.startswith("/s/"):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp

DB_PATH = os.environ.get("DB_PATH", "/data/secrets.db")


def _load_secret_key():
    sk = os.environ.get("SECRET_KEY")
    if sk:
        return sk
    keyfile = os.path.join(os.path.dirname(DB_PATH) or ".", ".secret_key")
    try:
        with open(keyfile) as f:
            return f.read().strip()
    except FileNotFoundError:
        k = secrets.token_hex(32)
        with open(keyfile, "w") as f:
            f.write(k)
        os.chmod(keyfile, 0o600)
        return k


app.secret_key = _load_secret_key()
# Ciphertext is base64 (AES-GCM adds a 16-byte tag); allow generous input.
MAX_DATA = 500_000
USERNAME_RE = re.compile(r"^[A-Za-z0-9_-]{3,40}$")

MODE_ONCE = "once"    # delete after first successful read
MODE_TIME = "time"    # delete after a chosen moment
MODE_NEVER = "never"  # keep forever


def get_db():
    con = sqlite3.connect(DB_PATH, timeout=10)
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA journal_mode=WAL")
    con.execute("PRAGMA busy_timeout=10000")
    return con


def init_db():
    con = get_db()
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS secrets (
            id TEXT PRIMARY KEY,
            data TEXT NOT NULL,
            salt TEXT NOT NULL,
            iv TEXT NOT NULL,
            mode TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            opened_at TEXT
        )
        """
    )
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY COLLATE NOCASE,
            created_at TEXT NOT NULL
        )
        """
    )
    # Migrate older databases that lack the newer columns.
    cols = {r["name"] for r in con.execute("PRAGMA table_info(secrets)").fetchall()}
    if "title" not in cols:
        con.execute("ALTER TABLE secrets ADD COLUMN title TEXT")
    if "username" not in cols:
        con.execute("ALTER TABLE secrets ADD COLUMN username TEXT")
    if "has_password" not in cols:
        con.execute("ALTER TABLE secrets ADD COLUMN has_password INTEGER NOT NULL DEFAULT 1")
    if "revoked_at" not in cols:
        con.execute("ALTER TABLE secrets ADD COLUMN revoked_at TEXT")
    if "status_id" not in cols:
        con.execute("ALTER TABLE secrets ADD COLUMN status_id TEXT")
        # backfill existing rows with a fresh random status_id
        for r in con.execute("SELECT id FROM secrets WHERE status_id IS NULL").fetchall():
            con.execute("UPDATE secrets SET status_id = ? WHERE id = ?", (secrets.token_urlsafe(12), r["id"]))
    con.commit()
    con.close()


def sweep_expired():
    """Periodically wipe ciphertext of time-expired secrets (hygiene)."""
    while True:
        time.sleep(60)
        now = datetime.now().isoformat(timespec="seconds")
        con = get_db()
        con.execute(
            "UPDATE secrets SET data = '', salt = '', iv = '' "
            "WHERE mode = ? AND expires_at IS NOT NULL AND expires_at <= ? AND data != ''",
            (MODE_TIME, now),
        )
        con.execute(
            "UPDATE secrets SET data = '', salt = '', iv = '' "
            "WHERE revoked_at IS NOT NULL AND data != ''"
        )
        con.commit()
        con.close()


def load_secret(sid):
    con = get_db()
    row = con.execute("SELECT * FROM secrets WHERE id = ?", (sid,)).fetchone()
    con.close()
    return row


def is_available(row):
    """Available if it exists, is not revoked, and is not yet read (once) or expired (time)."""
    if row is None or row["data"] == "" or row["revoked_at"]:
        return False
    if row["mode"] == MODE_ONCE and row["opened_at"]:
        return False
    if row["mode"] == MODE_TIME and row["expires_at"]:
        if datetime.now() > datetime.fromisoformat(row["expires_at"]):
            return False
    return True


def status_of(row):
    if row is None:
        return "not_found"
    if row["revoked_at"]:
        return "revoked"
    if row["mode"] == MODE_ONCE and row["opened_at"]:
        return "opened"
    if row["mode"] == MODE_TIME and row["expires_at"] and datetime.now() > datetime.fromisoformat(row["expires_at"]):
        return "expired"
    if row["opened_at"]:
        return "opened"
    return "waiting"


def get_user(username):
    con = get_db()
    row = con.execute(
        "SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)
    ).fetchone()
    con.close()
    return row


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/create", methods=["POST"])
def create():
    data = (request.form.get("data") or "").strip()
    salt = (request.form.get("salt") or "").strip()
    iv = (request.form.get("iv") or "").strip()
    mode = request.form.get("mode") or MODE_ONCE
    title = (request.form.get("title") or "").strip()[:120] or None
    has_password = 1 if request.form.get("use_password") else 0
    # Optional fragment (e.g. "#k=...") that the client appends to the share URL
    # for password-less secrets. The fragment itself is never sent to the server
    # as part of a request path, but we do receive it here as a plain form field.
    fragment = (request.form.get("fragment") or "").strip()
    if fragment.startswith("#"):
        fragment = fragment[1:]
    fragment = "".join(c for c in fragment if c.isalnum() or c in "_=-")[:80]
    expires_at = None

    # Optional dashboard account
    username = None
    account_note = None
    if request.form.get("has_username"):
        username = (request.form.get("username") or "").strip()
        if not USERNAME_RE.match(username):
            return render_template(
                "index.html",
                error="Username must be 3-40 characters: letters, numbers, - or _.",
            ), 400
        con = get_db()
        existing = con.execute(
            "SELECT username FROM users WHERE username = ? COLLATE NOCASE", (username,)
        ).fetchone()
        if existing:
            username = existing["username"]
            account_note = "account_exists"
        else:
            con.execute(
                "INSERT INTO users (username, created_at) VALUES (?, ?)",
                (username, datetime.now().isoformat(timespec="seconds")),
            )
            account_note = "account_created"
        con.commit()
        con.close()

    if not data or not salt or not iv:
        return render_template("index.html", error="Something went wrong — please try again."), 400
    if len(data) > MAX_DATA:
        return render_template("index.html", error="Text is too long."), 400
    if mode not in (MODE_ONCE, MODE_TIME, MODE_NEVER):
        mode = MODE_ONCE
    if mode == MODE_TIME:
        raw = (request.form.get("expires_at") or "").strip()
        if not raw:
            return render_template("index.html", error="Please pick an expiry date and time."), 400
        try:
            expires_at = datetime.fromisoformat(raw).isoformat(timespec="seconds")
        except ValueError:
            return render_template("index.html", error="Invalid expiry date."), 400

    sid = secrets.token_urlsafe(12)
    status_id = secrets.token_urlsafe(12)  # separate id for status/revoke URLs (never the share id)
    con = get_db()
    con.execute(
        "INSERT INTO secrets (id, status_id, data, salt, iv, mode, created_at, expires_at, title, username, has_password) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
        (sid, status_id, data, salt, iv, mode, datetime.now().isoformat(timespec="seconds"),
         expires_at, title, username, has_password),
    )
    con.commit()
    con.close()

    base = request.host_url.rstrip("/")
    result = {
        "status_url": f"{base}{url_for('status', status_id=status_id)}",
        "share_url": f"{base}{url_for('share', sid=sid)}",
        "mode": mode,
        "expires_at": expires_at,
        "has_password": bool(has_password),
        "account_note": account_note,
        "username": username,
        "title": title,
    }
    if request.accept_mimetypes.accept_json and not request.accept_mimetypes.accept_html:
        return jsonify(result)
    return render_template("created.html", **result)


@app.route("/s/<status_id>")
def status(status_id):
    con = get_db()
    row = con.execute("SELECT * FROM secrets WHERE status_id = ?", (status_id,)).fetchone()
    con.close()
    return render_template(
        "status.html",
        state=status_of(row),
        mode=row["mode"] if row else None,
        created_at=row["created_at"] if row else None,
        opened_at=row["opened_at"] if row else None,
        expires_at=row["expires_at"] if row else None,
        title=row["title"] if row else None,
    )


@app.route("/share/<sid>")
def share(sid):
    row = load_secret(sid)
    if not is_available(row):
        return render_template("gone.html"), 404
    return render_template(
        "share.html",
        sid=sid,
        mode=row["mode"],
        expires_at=row["expires_at"],
        has_password=bool(row["has_password"]),
    )


_fetch_log = {}
FETCH_LIMIT = 10  # per sid per hour


def fetch_allowed(sid):
    now = time.time()
    lst = [t for t in _fetch_log.get(sid, []) if now - t < 3600]
    if len(lst) >= FETCH_LIMIT:
        return False
    lst.append(now)
    _fetch_log[sid] = lst
    return True


@app.route("/share/<sid>/data")
def share_data(sid):
    """Returns only the ciphertext material — the server never sees the key.

    Password-less secrets are burned atomically server-side on first fetch
    (BEGIN IMMEDIATE), so the ciphertext exists exactly once.
    """
    if not fetch_allowed(sid):
        return jsonify({"error": "rate limited"}), 429
    row = load_secret(sid)
    if not is_available(row):
        return jsonify({"error": "gone"}), 404
    if not row["has_password"]:
        con = get_db()
        try:
            con.execute("BEGIN IMMEDIATE")
            row2 = con.execute("SELECT * FROM secrets WHERE id = ?", (sid,)).fetchone()
            if not is_available(row2):
                con.rollback()
                con.close()
                return jsonify({"error": "gone"}), 404
            payload = {"salt": row2["salt"], "iv": row2["iv"], "data": row2["data"],
                       "has_password": False}
            opened_at = datetime.now().isoformat(timespec="seconds")
            con.execute("UPDATE secrets SET data = '', salt = '', iv = '', opened_at = ? WHERE id = ?",
                        (opened_at, sid))
            con.commit()
        finally:
            con.close()
        return jsonify(payload)
    return jsonify({
        "salt": row["salt"],
        "iv": row["iv"],
        "data": row["data"],
        "has_password": bool(row["has_password"]),
    })


@app.route("/share/<sid>/reveal", methods=["GET"])
def reveal(sid):
    row = load_secret(sid)
    if not is_available(row):
        return render_template("gone.html"), 404
    return render_template("reveal.html", sid=sid, has_password=bool(row["has_password"]))


@app.route("/share/<sid>/opened", methods=["POST"])
def opened(sid):
    """Called by the client after successful client-side decryption."""
    row = load_secret(sid)
    if not is_available(row):
        return jsonify({"error": "gone"}), 404
    opened_at = datetime.now().isoformat(timespec="seconds")
    con = get_db()
    if row["mode"] == MODE_ONCE:
        con.execute(
            "UPDATE secrets SET data = '', salt = '', iv = '', opened_at = ? WHERE id = ?",
            (opened_at, sid),
        )
    else:
        con.execute("UPDATE secrets SET opened_at = COALESCE(opened_at, ?) WHERE id = ?", (opened_at, sid))
    con.commit()
    con.close()
    return jsonify({"ok": True, "burned": row["mode"] == MODE_ONCE})


_usercheck_log = {}


def _rl(key, limit=10, window=60):
    now = time.time()
    lst = [t for t in _usercheck_log.get(key, []) if now - t < window]
    if len(lst) >= limit:
        return False
    lst.append(now)
    _usercheck_log[key] = lst
    return True


@app.route("/check_username")
def check_username():
    """Live availability check for the dashboard username field on the homepage."""
    if not _rl("ip:" + (request.remote_addr or "?")):
        return jsonify({"valid": False, "exists": False, "message": "Too many requests."}), 429
    username = (request.args.get("username") or "").strip()
    if not USERNAME_RE.match(username):
        return jsonify({"valid": False, "exists": False,
                        "message": "Username must be 3-40 characters: letters, numbers, - or _."})
    return jsonify({"valid": True, "exists": get_user(username) is not None})


@app.route("/dashboard", methods=["GET", "POST"])
def dashboard_login():
    if request.method == "POST":
        username = (request.form.get("username") or "").strip()
        if not username:
            return render_template("dashboard_login.html", error="Please enter your username."), 400
        if get_user(username):
            return redirect(url_for("dashboard", username=username))
        return render_template(
            "dashboard_login.html",
            error="No dashboard found for this username. It is created automatically when you share a secret with a username.",
        ), 404
    return render_template("dashboard_login.html")


@app.route("/dashboard/<username>")
def dashboard(username):
    user = get_user(username)
    if user is None:
        return render_template(
            "dashboard_login.html",
            error="No dashboard found for this username.",
        ), 404
    con = get_db()
    rows = con.execute(
        "SELECT * FROM secrets WHERE username = ? COLLATE NOCASE ORDER BY created_at DESC",
        (user["username"],),
    ).fetchall()
    con.close()
    items = []
    base = request.host_url.rstrip("/")
    for row in rows:
        items.append({
            "sid": row["id"],
            "title": row["title"],
            "mode": row["mode"],
            "created_at": row["created_at"],
            "expires_at": row["expires_at"],
            "opened_at": row["opened_at"],
            "state": status_of(row),
            "available": is_available(row),
            # Deliberately NO share_url here: the dashboard has no password, so a
            # guessed username must never be able to open the secret itself.
            # The status link only shows whether it was opened.
            "status_url": f"{base}{url_for('status', status_id=row['status_id'])}",
            "revoke_url": url_for("revoke", username=user["username"], status_id=row["status_id"]),
        })
    return render_template("dashboard.html", username=user["username"], items=items)


def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return session["csrf"]


@app.context_processor
def inject_csrf():
    return {"csrf_token": csrf_token}


@app.route("/dashboard/<username>/revoke/<status_id>", methods=["POST"])
def revoke(username, status_id):
    """Revoke a secret: mark it revoked and wipe the ciphertext immediately."""
    tok = request.form.get("csrf") or ""
    if not tok or not secrets.compare_digest(tok, session.get("csrf", "")):
        return jsonify({"error": "invalid csrf"}), 400
    user = get_user(username)
    if user is None:
        return render_template("dashboard_login.html", error="No dashboard found for this username."), 404
    con = get_db()
    row = con.execute(
        "SELECT * FROM secrets WHERE status_id = ? AND username = ? COLLATE NOCASE", (status_id, user["username"])
    ).fetchone()
    if row is None:
        con.close()
        return jsonify({"error": "not_found"}), 404
    now = datetime.now().isoformat(timespec="seconds")
    con.execute(
        "UPDATE secrets SET revoked_at = ?, data = '', salt = '', iv = '' WHERE id = ?",
        (now, row["id"]),
    )
    con.commit()
    con.close()
    return redirect(url_for("dashboard", username=user["username"]))


init_db()


def start_sweeper_once():
    import fcntl
    lockfile = os.path.join(os.path.dirname(DB_PATH) or ".", ".sweeper.lock")
    fh = open(lockfile, "w")
    try:
        fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        return
    threading.Thread(target=sweep_expired, daemon=True).start()


start_sweeper_once()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
