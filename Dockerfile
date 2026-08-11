# syntax=docker/dockerfile:1
FROM python:3.12-slim AS base

# Prevents Python from writing .pyc files and buffers stdout - useful for logs.
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Create a non-root user to run the application (least privilege).
RUN groupadd --gid 1000 siem && useradd --uid 1000 --gid siem --shell /bin/bash --create-home siem

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Ensure the data directory (SQLite DB location) exists and is writable by the app user.
RUN mkdir -p /app/data && chown -R siem:siem /app

USER siem

EXPOSE 8000

# Basic container-level healthcheck against the unauthenticated /health endpoint.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request,sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3).status==200 else 1)"

CMD ["uvicorn", "siem.main:app", "--host", "0.0.0.0", "--port", "8000"]
