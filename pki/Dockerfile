FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN pip install --no-cache-dir cryptography==51.0.0

WORKDIR /app
COPY generate_pki.py /app/generate_pki.py

# The compose service appends: --out /pki
ENTRYPOINT ["python", "/app/generate_pki.py"]
