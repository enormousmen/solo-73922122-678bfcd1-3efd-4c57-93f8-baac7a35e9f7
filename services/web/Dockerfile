FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY web/ /app/web/
COPY healthcheck.py /app/healthcheck.py

EXPOSE 8443 8444 8445

HEALTHCHECK --interval=5s --timeout=6s --start-period=10s --retries=12 \
    CMD ["python", "/app/healthcheck.py"]

CMD ["python", "-m", "web.server"]
