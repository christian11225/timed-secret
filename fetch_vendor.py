"""Download the pinned crypto-js@4.2.0 modules and concatenate them into
static/vendor/crypto-js.min.js. Used by the Dockerfile at image build time.
Each module is verified against a pinned SHA-256 (supply-chain protection);
the build FAILS if a hash does not match. The bundle is not committed to git.
"""
import hashlib
import pathlib
import urllib.request

MODS = ["core", "enc-base64", "cipher-core", "pad-pkcs7", "sha256", "hmac", "pbkdf2", "aes"]
BASE = "https://cdn.jsdelivr.net/npm/crypto-js@4.2.0/{}.min.js"
EXPECTED_SHA256 = {
    "core": "c89ac3d745a26dfef867ad95dd86267e99ea8def6cf9703c9fa3ed9250c0c103",
    "enc-base64": "742d7afd40339dbcd3ce316eb364df50a393cd22b4220c3b1d6b26c09f5d7de2",
    "cipher-core": "781f4e5a1efe82b747746cce7732673949f6b0be3ce4ea884cfe664638a27513",
    "pad-pkcs7": "b28bcca9fcc957626d53c7bdf4ea8ca26c3545fdf2c2f0c77fa5f536830cd803",
    "sha256": "d5c6d6b8638859d8747fbeb73d7a5ec2a0891590232ff191497f0c2cfb90a50f",
    "hmac": "e48daeea2c5501ff364cf3955f09ed6ef35dad9f59d27c411e609f2afc5697b6",
    "pbkdf2": "dd82cd5bc0f2aa8f400647b6ae126733fae14b6d67965076e509c4eef37dcfa7",
    "aes": "3afbe28c75b779705ad0c7c4ebb2114847362d824e6e4f150b3244ea6beecb31",
}

out = pathlib.Path(__file__).parent / "static" / "vendor" / "crypto-js.min.js"
out.parent.mkdir(parents=True, exist_ok=True)
with out.open("wb") as f:
    for m in MODS:
        data = urllib.request.urlopen(BASE.format(m)).read()
        digest = hashlib.sha256(data).hexdigest()
        if digest != EXPECTED_SHA256[m]:
            raise SystemExit(f"SHA-256 mismatch for crypto-js {m}: {digest} != {EXPECTED_SHA256[m]}")
        f.write(data)
        f.write(b"\n")
print("vendored crypto-js (verified):", out.stat().st_size, "bytes ->", out)
