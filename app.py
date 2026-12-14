import os
import secrets
import sqlite3
import threading
import time
from datetime import datetime

from flask import Flask, jsonify, render_template, request, url_for
from werkzeug.middleware.proxy_fix import ProxyFix

app = Flask(__name__)
app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

DB_PATH = os.environ.get("DB_PATH", "/data/secrets.db")
# Ciphertext is base64 (AES-GCM adds a 16-byte tag); allow generous input.
MAX_DATA = 500_000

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
        con.commit()
        con.close()


def load_secret(sid):
    con = get_db()
    row = con.execute("SELECT * FROM secrets WHERE id = ?", (sid,)).fetchone()
    con.close()
    return row


def is_available(row):
    """Available if it exists and is not yet read (once) or expired (time)."""
    if row is None or row["data"] == "":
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
    data = (request.form.get("data") or "").strip()
    salt = (request.form.get("salt") or "").strip()
    iv = (request.form.get("iv") or "").strip()
    mode = request.form.get("mode") or MODE_ONCE
    expires_at = None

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
    con = get_db()
    con.execute(
        "INSERT INTO secrets (id, data, salt, iv, mode, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
        (sid, data, salt, iv, mode, datetime.now().isoformat(timespec="seconds"), expires_at),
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


@app.route("/share/<sid>/data")
def share_data(sid):
    """Returns only the ciphertext material — the server never sees the key."""
    row = load_secret(sid)
    if not is_available(row):
        return jsonify({"error": "gone"}), 404
    return jsonify({"salt": row["salt"], "iv": row["iv"], "data": row["data"]})


@app.route("/share/<sid>/reveal", methods=["GET"])
def reveal(sid):
    row = load_secret(sid)
    if not is_available(row):
        return render_template("gone.html"), 404
    return render_template("reveal.html", sid=sid)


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


init_db()
threading.Thread(target=sweep_expired, daemon=True).start()

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=80)
