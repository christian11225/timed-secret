FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Vendored CryptoJS fallback (only the modules we use), pinned to 4.2.0.
# Needed because crypto.subtle is unavailable on plain HTTP in Chromium/Brave.
RUN mkdir -p static/vendor \
 && for m in core enc-base64 cipher-core pad-pkcs7 aes pbkdf2 sha256 hmac; do \
      curl -fsSL "https://cdn.jsdelivr.net/npm/crypto-js@4.2.0/$m.min.js" -o "/tmp/$m.min.js" || exit 1; \
    done \
 && cat /tmp/core.min.js /tmp/enc-base64.min.js /tmp/cipher-core.min.js /tmp/pad-pkcs7.min.js \
        /tmp/aes.min.js /tmp/pbkdf2.min.js /tmp/sha256.min.js /tmp/hmac.min.js \
        > static/vendor/crypto-js.min.js \
 && rm -f /tmp/*.min.js

COPY . .

ENV DB_PATH=/data/secrets.db
EXPOSE 80

CMD ["gunicorn", "-b", "0.0.0.0:80", "-w", "2", "--timeout", "60", "app:app"]
