FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /app

COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY drill/ /app/drill/
COPY healthcheck.py /app/healthcheck.py

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=6s --start-period=8s --retries=12 \
    CMD ["python", "/app/healthcheck.py"]

CMD ["python", "-m", "uvicorn", "drill.main:app", "--host", "0.0.0.0", "--port", "8000"]
