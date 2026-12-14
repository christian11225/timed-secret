import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime

from flask import Flask, abort, render_template, request, url_for
from werkzeug.middleware.proxy_fix import ProxyFix
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

DB_PATH = os.environ.get("DB_PATH", "/data/secrets.db")
MAX_CONTENT = 100_000

MODE_ONCE = "once"    # delete after first successful read
MODE_TIME = "time"    # delete after a chosen moment
MODE_NEVER = "never"  # keep forever


def get_db():
    con = sqlite3.connect(DB_PATH)
    con.row_factory = sqlite3.Row
    return con


def init_db():
    con = get_db()
    con.execute(
        """
        CREATE TABLE IF NOT EXISTS secrets (
            id TEXT PRIMARY KEY,
            content TEXT NOT NULL,
            password_hash TEXT NOT NULL,
            mode TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT,
            opened_at TEXT
        )
        """
    )
    con.commit()
    con.close()


def sweep_expired():
    """Periodically wipe content of time-expired secrets (hygiene)."""
    while True:
        time.sleep(60)
        now = datetime.now().isoformat(timespec="seconds")
        con = get_db()
        con.execute(
            "UPDATE secrets SET content = '' "
            "WHERE mode = ? AND expires_at IS NOT NULL AND expires_at <= ? AND content != ''",
            (MODE_TIME, now),
        )
        con.commit()
        con.close()


def load_secret(sid):
    con = get_db()
    row = con.execute("SELECT * FROM secrets WHERE id = ?", (sid,)).fetchone()
    con.close()
    return row


def is_available(row):
    """A secret is available if it exists and is not yet read (once) or expired (time)."""
    if row is None or row["content"] == "":
        return False
    if row["mode"] == MODE_ONCE and row["opened_at"]:
        return False
    if row["mode"] == MODE_TIME and row["expires_at"]:
        if datetime.now() > datetime.fromisoformat(row["expires_at"]):
            return False
    return True


def status_of(row):
    """Human-readable status for the uploader's status link."""
    if row is None:
        return "not_found"
    if row["mode"] == MODE_ONCE and row["opened_at"]:
        return "opened"
    if row["mode"] == MODE_TIME and row["expires_at"] and datetime.now() > datetime.fromisoformat(row["expires_at"]):
        return "expired"
    if row["opened_at"]:
        return "opened"
    return "waiting"


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/create", methods=["POST"])
def create():
    content = (request.form.get("content") or "").strip()
    password = request.form.get("password") or ""
    mode = request.form.get("mode") or MODE_ONCE
    expires_at = None

    if not content:
        return render_template("index.html", error="Please enter some text."), 400
    if len(content) > MAX_CONTENT:
        return render_template("index.html", error=f"Text is too long (max {MAX_CONTENT} characters)."), 400
    if not password:
        return render_template("index.html", error="Please choose a password."), 400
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
    con = get_db()
    con.execute(
        "INSERT INTO secrets (id, content, password_hash, mode, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)",
        (sid, content, generate_password_hash(password), mode, datetime.now().isoformat(timespec="seconds"), expires_at),
    )
    con.commit()
    con.close()

    base = request.host_url.rstrip("/")
    return render_template(
        "created.html",
        status_url=f"{base}{url_for('status', sid=sid)}",
        share_url=f"{base}{url_for('share', sid=sid)}",
        mode=mode,
        expires_at=expires_at,
    )


@app.route("/s/<sid>")
def status(sid):
    row = load_secret(sid)
    return render_template(
        "status.html",
        state=status_of(row),
        mode=row["mode"] if row else None,
        created_at=row["created_at"] if row else None,
        opened_at=row["opened_at"] if row else None,
        expires_at=row["expires_at"] if row else None,
    )


@app.route("/share/<sid>")
def share(sid):
    row = load_secret(sid)
    if not is_available(row):
        return render_template("gone.html"), 404
    return render_template("share.html", sid=sid)


@app.route("/share/<sid>/reveal", methods=["GET", "POST"])
def reveal(sid):
    row = load_secret(sid)
    if not is_available(row):
        return render_template("gone.html"), 404

    if request.method == "GET":
        return render_template("reveal.html", sid=sid)

    password = request.form.get("password") or ""
    if not check_password_hash(row["password_hash"], password):
        return render_template("reveal.html", sid=sid, error="Wrong password. Try again."), 403

    # Correct password: mark opened and show the secret.
    opened_at = datetime.now().isoformat(timespec="seconds")
    con = get_db()
    if row["mode"] == MODE_ONCE:
        # Burn after reading: keep the row for the status page, wipe the content.
        con.execute(
            "UPDATE secrets SET content = '', opened_at = ? WHERE id = ?",
            (opened_at, sid),
        )
    else:
        con.execute("UPDATE secrets SET opened_at = COALESCE(opened_at, ?) WHERE id = ?", (opened_at, sid))
    con.commit()
    con.close()

    return render_template("secret.html", content=row["content"], burned=(row["mode"] == MODE_ONCE))


init_db()
threading.Thread(target=sweep_expired, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
