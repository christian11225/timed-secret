"""Download the pinned crypto-js@4.2.0 modules and concatenate them into
static/vendor/crypto-js.min.js. Used by the Dockerfile at image build time
and by static/vendor/build.sh. The minified bundle is not committed to git.
"""
import pathlib
import urllib.request

# Order matters: cipher-core before aes, sha256+hmac before pbkdf2.
MODS = ["core", "enc-base64", "cipher-core", "pad-pkcs7", "sha256", "hmac", "pbkdf2", "aes"]
BASE = "https://cdn.jsdelivr.net/npm/crypto-js@4.2.0/{}.min.js"

out = pathlib.Path(__file__).parent / "static" / "vendor" / "crypto-js.min.js"
out.parent.mkdir(parents=True, exist_ok=True)
with out.open("wb") as f:
    for m in MODS:
        f.write(urllib.request.urlopen(BASE.format(m)).read())
        f.write(b"\n")  # modules end with a // comment and no newline — separate them!
print("vendored crypto-js:", out.stat().st_size, "bytes ->", out)
