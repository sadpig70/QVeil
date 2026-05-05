# Dockerfile for the HNDL (Harvest-Now-Decrypt-Later) scoring server
# Base: python:3.12-slim-bookworm
# Port: 8001
# Entry: uvicorn main:app --host 0.0.0.0 --port 8001

FROM python:3.12-slim-bookworm AS base

# System dependencies for numpy/scikit-learn
RUN apt-get update && apt-get install -y --no-install-recommends \
    libgomp1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

# ─── Build Stage ──────────────────────────────────────────────────────────────
FROM base AS builder

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# ─── Runtime Stage ────────────────────────────────────────────────────────────
FROM base AS runtime

# Copy installed packages from builder
COPY --from=builder /usr/local/lib/python3.12/site-packages /usr/local/lib/python3.12/site-packages
COPY --from=builder /usr/local/bin /usr/local/bin

# Copy application source
COPY main.py schemas.py ./

# Copy feature extractor module
COPY ../extractor/features.py ./features.py

# Copy model artifact (built separately by train.py)
# If hndl_model.pkl is not present at build time, the server starts in stub mode.
COPY hndl_model.pkl* ./

# Non-root user for security
RUN groupadd -r hndl && useradd -r -g hndl hndl
USER hndl

# Environment defaults
ENV HNDL_MODEL_PATH=/app/hndl_model.pkl
ENV HNDL_ALERT_THRESHOLD=-0.1
ENV HNDL_PORT=8001
ENV HNDL_CORS_ORIGINS=http://localhost:3000

EXPOSE 8001

# Health check
HEALTHCHECK --interval=10s --timeout=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8001/health')"

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8001", \
     "--log-level", "info", "--access-log"]
