"""
Pydantic v2 schemas for the HNDL FastAPI inference server.
"""
from __future__ import annotations

from pydantic import BaseModel, Field, field_validator
from typing import Optional


class ConnectionFeatureRequest(BaseModel):
    """Input schema for POST /score — per-connection TLS metadata."""

    connection_id: str = Field(
        default="",
        description="Unique identifier for this connection (e.g., Envoy connection ID)",
        example="cluster0-connection-12345",
    )
    bytes_sent: float = Field(
        default=0.0,
        ge=0,
        description="Total bytes sent in this connection",
        example=4096.0,
    )
    bytes_recv: float = Field(
        default=0.0,
        ge=0,
        description="Total bytes received in this connection",
        example=1024.0,
    )
    duration_ms: float = Field(
        default=0.0,
        ge=0,
        description="Connection duration in milliseconds",
        example=150.0,
    )
    cipher_suite: str = Field(
        default="",
        description="TLS cipher suite name (e.g., X25519Kyber768Draft00)",
        example="X25519Kyber768Draft00",
    )
    tls_version: str = Field(
        default="TLSv1.3",
        description="TLS protocol version",
        example="TLSv1.3",
    )
    sni: str = Field(
        default="",
        description="Server Name Indication (SNI) from ClientHello",
        example="api.example.com",
    )
    packet_count: float = Field(
        default=0.0,
        ge=0,
        description="Total packet count for this connection",
        example=42.0,
    )
    inter_arrival_times_ms: list[float] = Field(
        default_factory=list,
        description="List of inter-packet arrival times in milliseconds",
        example=[10.5, 12.3, 9.8],
    )
    cert_age_days: float = Field(
        default=30.0,
        ge=0,
        description="Age of the server certificate in days",
        example=30.0,
    )
    unique_dest_ports: int = Field(
        default=1,
        ge=1,
        description="Number of unique destination ports from this source IP in the last 1 minute",
        example=3,
    )
    handshake_duration_ms: float = Field(
        default=0.0,
        ge=0,
        description="TLS handshake duration in milliseconds",
        example=8.5,
    )
    resumption: bool = Field(
        default=False,
        description="True if this connection used TLS session resumption",
        example=False,
    )

    @field_validator("tls_version")
    @classmethod
    def validate_tls_version(cls, v: str) -> str:
        allowed = {"TLSv1.0", "TLSv1.1", "TLSv1.2", "TLSv1.3",
                   "TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}
        if v not in allowed:
            return "TLSv1.3"  # default to TLS 1.3 if unknown
        return v


class ScoreResponse(BaseModel):
    """Response schema for POST /score."""

    connection_id: str = Field(
        description="Echo of the input connection_id",
        example="cluster0-connection-12345",
    )
    score: float = Field(
        description="IsolationForest anomaly score. Lower = more anomalous. Threshold = -0.1",
        example=-0.05,
    )
    alert: bool = Field(
        description="True if score < -0.1, indicating a potential HNDL capture pattern",
        example=False,
    )
    threshold: float = Field(
        default=-0.1,
        description="Alert threshold (score below this triggers alert)",
        example=-0.1,
    )
    model_version: str = Field(
        description="Version of the HNDL model used for scoring",
        example="0.1.0",
    )


class HealthResponse(BaseModel):
    """Response schema for GET /health."""

    status: str = Field(
        description="Service health status",
        example="ok",
    )
    model_version: Optional[str] = Field(
        default=None,
        description="Version of the loaded HNDL model",
        example="0.1.0",
    )
    model_loaded: bool = Field(
        description="True if the model artifact is loaded and ready",
        example=True,
    )


class AlertListResponse(BaseModel):
    """Response schema for GET /alerts — recent HNDL alerts."""

    alerts: list[AlertEntry] = Field(
        description="List of recent HNDL alerts",
        default_factory=list,
    )
    total: int = Field(
        description="Total number of alerts in the response",
        example=0,
    )


class AlertEntry(BaseModel):
    """A single HNDL alert entry."""

    connection_id: str
    score: float
    timestamp: str
    sni: Optional[str] = None
    source_ip: Optional[str] = None


# Rebuild models to resolve forward references
AlertListResponse.model_rebuild()
