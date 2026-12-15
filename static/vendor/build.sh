#!/bin/sh
# Regenerate static/vendor/crypto-js.min.js from the pinned crypto-js@4.2.0 modules
# (same commands as in the Dockerfile). The minified bundle is intentionally
# NOT committed to git.
set -e
cd "$(dirname "$0")"
for m in core enc-base64 cipher-core pad-pkcs7 aes pbkdf2 sha256 hmac; do
  curl -fsSL "https://cdn.jsdelivr.net/npm/crypto-js@4.2.0/$m.min.js" -o "$m.min.js"
done
cat core.min.js enc-base64.min.js cipher-core.min.js pad-pkcs7.min.js \
    aes.min.js pbkdf2.min.js sha256.min.js hmac.min.js > crypto-js.min.js
rm -f core.min.js enc-base64.min.js cipher-core.min.js pad-pkcs7.min.js \
      aes.min.js pbkdf2.min.js sha256.min.js hmac.min.js
echo "OK: crypto-js.min.js ($(wc -c < crypto-js.min.js) bytes)"
