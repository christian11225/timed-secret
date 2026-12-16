FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Vendored CryptoJS fallback (pinned crypto-js@4.2.0), fetched at image build.
# Needed because crypto.subtle is unavailable on plain HTTP in Chromium/Brave.
COPY fetch_vendor.py .
RUN python fetch_vendor.py

COPY . .

ENV DB_PATH=/data/secrets.db
EXPOSE 80

RUN useradd -m -u 10001 appuser && mkdir -p /data && chown -R appuser /data
USER appuser
CMD ["gunicorn", "-b", "0.0.0.0:80", "-w", "2", "--timeout", "60", "app:app"]
