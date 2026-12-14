# Timed Secret

A small, fruity one-time-secret web app. Share a secret text and get two links:

1. **A status link** (for you) — shows whether the secret has been opened yet.
2. **A share link** (for the recipient) — shows a button; the recipient must enter
   the password you chose before the text is revealed.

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
