#!/bin/sh
# Regenerate static/vendor/crypto-js.min.js via the repo-root script
# (same download as in the Dockerfile). The minified bundle is intentionally
# NOT committed to git.
set -e
cd "$(dirname "$0")/../.."
python3 fetch_vendor.py
