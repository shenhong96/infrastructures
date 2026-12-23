FROM python:3.12-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
        git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

ARG C2G_REPO=https://github.com/rogsme/caldav2google
# Bump deliberately: auth_google.py and sync_logic.py below overwrite upstream's copies.
ARG C2G_REF=156a9cccb5b05777a506dc4c0fd8c3a7d2fdc4ef
RUN git clone "$C2G_REPO" /app && git -C /app checkout "$C2G_REF"

RUN pip install --no-cache-dir \
        "caldav>=1.4.0,<2" \
        "icalendar>=6.1.0,<7" \
        "google-api-python-client>=2.154.0" \
        "google-auth>=2.36,<3" \
        "google-auth-httplib2>=0.2.0" \
        "google-auth-oauthlib>=1.2.1,<2" \
        "python-dotenv>=1.0.1"

COPY auth_google.py /app/src/auth_google.py

COPY sync_logic.py /app/src/sync_logic.py

COPY entrypoint.sh /usr/local/bin/entrypoint.sh
RUN chmod +x /usr/local/bin/entrypoint.sh

ENV PYTHONPATH=/app \
    PYTHONUNBUFFERED=1 \
    SYNC_INTERVAL=600

# Upstream reads token.json and writes calendar_sync.json in the CWD; /data is the persistent mount.
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
