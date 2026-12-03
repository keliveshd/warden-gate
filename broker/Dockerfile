# vault-broker runtime.
#
# Debian slim rather than Alpine: `cryptography` (pulled in by pywebpush) ships
# manylinux wheels, while a musl build would compile Rust from source at build time.
FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# app.py is the server; i18n.py holds every user-facing string (zh/en).
COPY app.py i18n.py /app/

# state volume: request metadata + push subscriptions (never secrets)
RUN useradd --system --uid 10001 --create-home --home-dir /home/broker broker \
    && mkdir -p /data && chown -R broker:broker /data /app
USER broker

VOLUME ["/data"]
EXPOSE 3200

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:3200/healthz',timeout=3)"

CMD ["python", "-u", "/app/app.py"]
