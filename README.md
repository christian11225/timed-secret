# Timed Secret

A small, fruity one-time-secret web app. Share a secret text and get two links:

1. **A status link** (for you) — shows whether the secret has been opened yet.
2. **A share link** (for the recipient) — shows the terms of the secret (one-time,
   expiry date, password required or not) and a button to reveal the text.

## Dashboard

Optionally attach a secret to a **username** (no password — the username alone is the
"key", so pick an unguessable one and keep it private). The dashboard at `/dashboard`
shows an overview of all secrets shared under that username: title, status
(waiting / opened / expired), creation/open/expiry times and a status link.
Share links are deliberately **not** listed (the dashboard has no password, so a
guessed username must not be able to open secrets).
It never shows the secret text itself. When creating a secret with a username that
already exists, the secret is added to that account ("this account already exists");
a new username creates a new account automatically.

## Optional title

Each secret can get a **title** so you can tell them apart in the dashboard.
⚠️ The title is stored **unencrypted** — never put anything sensitive in it.

## Optional password

By default the recipient must enter a password to decrypt. You can also create a
secret **without a password** (less secure: anyone with the share link can read it).
In that case a random key is generated in the browser and carried in the share link's
URL fragment (`#k=...`), which is never sent to the server — the server still only
stores ciphertext. The fragment is preserved when clicking through to the reveal page.

## Deletion options

- **After it is read once** — the text is wiped immediately after a successful read.
- **At a chosen date and time** — the text is deleted automatically at that moment.
- **Never** — kept until you delete it yourself.

## Run it yourself

Requires Docker with the Compose plugin.

```bash
docker compose up -d --build
```

The app then listens on port `80`. Put it behind a reverse proxy / tunnel
(e.g. Cloudflare Tunnel) for HTTPS.

## How it works

- Python/Flask + SQLite, served by gunicorn.
- **End-to-end encrypted in the browser** (WebCrypto: PBKDF2-SHA256, 210k iterations → AES-GCM-256).
  The password never leaves the client; the server only stores salt, IV and ciphertext,
  so neither the server operator nor an attacker who compromises the server can read secrets.
- **Browser fallback:** `crypto.subtle` is only available in secure contexts (HTTPS/localhost).
  On plain HTTP (e.g. a LAN IP) Chromium/Brave hide it, so `static/crypto.js` falls back to a
  CryptoJS build fetched pinned at image build (PBKDF2-SHA256 → AES-256-CBC + HMAC-SHA256,
  encrypt-then-MAC). Fallback ciphertexts carry a `CBC:` prefix so decryption always picks
  the right scheme.
- Secrets are stored in `./data/secrets.db` (mounted volume) as ciphertext only.
- Burn-after-reading wipes the ciphertext but keeps a status row so the uploader
  can see it was opened.
- Expired time-based secrets are wiped by a background sweeper every minute.

## Configuration

| Env var   | Default            | Purpose              |
|-----------|--------------------|----------------------|
| `DB_PATH` | `/data/secrets.db` | SQLite database file |

## License

MIT — see [LICENSE](LICENSE).
