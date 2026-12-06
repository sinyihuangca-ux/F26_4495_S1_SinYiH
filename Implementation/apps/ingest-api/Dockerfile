# ingest-api: PCAP upload endpoint for edge agents.
# Build context: ingest-api/
#
# Runs as root so it can create <user>/comp/<computer>/pcaps/ under USERS_ROOT and so
# pcap-watcher (also root) can delete the uploaded files after conversion.
FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY app.py ./

EXPOSE 8080
# --proxy-headers: log the real client IPs passed on by the HTTPS reverse proxy.
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8080", "--proxy-headers", "--forwarded-allow-ips", "*"]
