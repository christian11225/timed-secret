FROM python:3.13-slim

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

ENV DB_PATH=/data/secrets.db
EXPOSE 80

CMD ["gunicorn", "-b", "0.0.0.0:80", "-w", "2", "--timeout", "60", "app:app"]
