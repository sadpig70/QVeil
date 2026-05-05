"""
HNDL Model Server — FastAPI inference endpoint for HNDL anomaly scoring.

Endpoints:
    POST /score    — Score a single TLS connection for HNDL patterns
    GET  /health   — Health check with model status
    GET  /alerts   — List recent HNDL alerts (in-memory ring buffer)
    GET  /metrics  — Prometheus-format scoring metrics

Envoy ext_proc integration:
    This server is called by Envoy's ext_proc filter on each new TLS connection.
    The filter sends ConnectionFeatureRequest, receives ScoreResponse.
    If alert=true, the filter can log a high-severity warning.

Performance target:
    POST /score < 200ms at p99 (typically < 5ms for IsolationForest)
"""
from __future__ import annotations

import os
import sys
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

import joblib
import numpy as np
import uvicorn
from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse

# Add extractor to path for feature vector conversion
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'extractor'))
from features import ConnectionFeatures, FEATURE_DIM

from schemas import (
    ConnectionFeatureRequest,
    ScoreResponse,
    HealthResponse,
    AlertListResponse,
    AlertEntry,
)

# ─── Configuration ────────────────────────────────────────────────────────────

MODEL_PATH = os.getenv("HNDL_MODEL_PATH", "hndl_model.pkl")
ALERT_THRESHOLD = float(os.getenv("HNDL_ALERT_THRESHOLD", "-0.1"))
PORT = int(os.getenv("HNDL_PORT", "8001"))
MAX_ALERTS_HISTORY = 1000
CORS_ORIGINS = os.getenv("HNDL_CORS_ORIGINS", "http://localhost:3000").split(",")

# ─── Global State ─────────────────────────────────────────────────────────────

_model = None
_model_version = "unloaded"
_alert_ring: deque[AlertEntry] = deque(maxlen=MAX_ALERTS_HISTORY)
_scoring_count = 0
_alert_count = 0
_total_latency_ms = 0.0


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Load model on startup, clean up on shutdown."""
    global _model, _model_version
    try:
        artifact = joblib.load(MODEL_PATH)
        _model = artifact["model"]
        _model_version = artifact.get("model_version", "unknown")
        print(f"[hndl-server] Model loaded from {MODEL_PATH} (version={_model_version})")
    except FileNotFoundError:
        print(f"[hndl-server] WARNING: model not found at {MODEL_PATH} — using stub mode")
        _model = None
        _model_version = "stub"
    yield
    print("[hndl-server] Shutting down")


# ─── Application ──────────────────────────────────────────────────────────────

app = FastAPI(
    title="HNDL Anomaly Detection Server",
    description=(
        "FastAPI inference server for Harvest-Now-Decrypt-Later (HNDL) anomaly scoring. "
        "Scores per-connection TLS metadata using an IsolationForest model."
    ),
    version="0.1.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
)


# ─── Endpoints ────────────────────────────────────────────────────────────────


@app.post("/score", response_model=ScoreResponse, tags=["inference"])
async def score(request: ConnectionFeatureRequest) -> ScoreResponse:
    """Score a TLS connection for HNDL anomaly patterns.

    Returns a score (float) and alert (bool). Alert is True when
    score < ALERT_THRESHOLD (default: -0.1).

    Typical p99 latency: < 5ms (IsolationForest inference is fast).
    """
    global _scoring_count, _alert_count, _total_latency_ms

    t_start = time.perf_counter()

    # Convert request to feature vector
    cf = ConnectionFeatures(
        bytes_sent=request.bytes_sent,
        bytes_recv=request.bytes_recv,
        duration_ms=request.duration_ms,
        cipher_suite=request.cipher_suite,
        tls_version=request.tls_version,
        sni=request.sni,
        packet_count=request.packet_count,
        inter_arrival_times_ms=request.inter_arrival_times_ms,
        cert_age_days=request.cert_age_days,
        unique_dest_ports=request.unique_dest_ports,
        handshake_duration_ms=request.handshake_duration_ms,
        resumption=request.resumption,
        connection_id=request.connection_id,
    )
    vec = cf.to_vector().reshape(1, -1)

    # Run inference
    if _model is not None:
        raw_score = float(_model.decision_function(vec)[0])
    else:
        # Stub mode: simple heuristic based on bytes_sent
        raw_score = 0.1 if request.bytes_sent < 10_000_000 else -0.2

    is_alert = raw_score < ALERT_THRESHOLD

    t_elapsed_ms = (time.perf_counter() - t_start) * 1000

    # Update counters
    _scoring_count += 1
    _total_latency_ms += t_elapsed_ms
    if is_alert:
        _alert_count += 1
        _alert_ring.append(AlertEntry(
            connection_id=request.connection_id,
            score=raw_score,
            timestamp=datetime.now(timezone.utc).isoformat(),
            sni=request.sni or None,
        ))

    return ScoreResponse(
        connection_id=request.connection_id,
        score=raw_score,
        alert=is_alert,
        threshold=ALERT_THRESHOLD,
        model_version=_model_version,
    )


@app.get("/health", response_model=HealthResponse, tags=["ops"])
async def health() -> HealthResponse:
    """Health check endpoint.

    Returns 200 OK with model status. Used by Kubernetes readiness probes.
    """
    return HealthResponse(
        status="ok",
        model_version=_model_version,
        model_loaded=_model is not None,
    )


@app.get("/alerts", response_model=AlertListResponse, tags=["alerts"])
async def get_alerts(limit: int = 100) -> AlertListResponse:
    """Return recent HNDL alerts from the in-memory ring buffer.

    Args:
        limit: Maximum number of alerts to return (default: 100).
    """
    recent = list(_alert_ring)[-limit:]
    return AlertListResponse(alerts=recent, total=len(recent))


@app.get("/metrics", response_class=PlainTextResponse, tags=["ops"])
async def metrics() -> str:
    """Prometheus-format metrics for the HNDL scoring service."""
    avg_latency = (
        _total_latency_ms / _scoring_count if _scoring_count > 0 else 0.0
    )
    alert_rate = _alert_count / _scoring_count if _scoring_count > 0 else 0.0

    return (
        "# HELP hndl_scoring_requests_total Total number of scoring requests\n"
        "# TYPE hndl_scoring_requests_total counter\n"
        f"hndl_scoring_requests_total {_scoring_count}\n"
        "\n"
        "# HELP hndl_alerts_total Total number of HNDL alerts triggered\n"
        "# TYPE hndl_alerts_total counter\n"
        f"hndl_alerts_total {_alert_count}\n"
        "\n"
        "# HELP hndl_alert_rate Fraction of connections that triggered alerts\n"
        "# TYPE hndl_alert_rate gauge\n"
        f"hndl_alert_rate {alert_rate:.6f}\n"
        "\n"
        "# HELP hndl_scoring_latency_ms_avg Average scoring latency in ms\n"
        "# TYPE hndl_scoring_latency_ms_avg gauge\n"
        f"hndl_scoring_latency_ms_avg {avg_latency:.3f}\n"
        "\n"
        "# HELP hndl_model_loaded 1 if model is loaded, 0 otherwise\n"
        "# TYPE hndl_model_loaded gauge\n"
        f"hndl_model_loaded {1 if _model is not None else 0}\n"
    )


# ─── Entry Point ──────────────────────────────────────────────────────────────

if __name__ == "__main__":
    uvicorn.run(
        "main:app",
        host="0.0.0.0",
        port=PORT,
        log_level="info",
        access_log=True,
    )
