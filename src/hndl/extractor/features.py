"""
Feature definitions for HNDL (Harvest-Now-Decrypt-Later) anomaly detection.

Feature vector layout (14 dimensions):
  [0]  bytes_sent_total         — total bytes sent in the connection
  [1]  bytes_recv_total         — total bytes received in the connection
  [2]  duration_ms              — connection duration in milliseconds
  [3]  cipher_suite_id          — cipher suite encoded as integer
  [4]  tls_version              — TLS version as integer (3.3=TLS1.2, 3.4=TLS1.3)
  [5]  sni_entropy              — Shannon entropy of the SNI string
  [6]  packet_count             — total packet count
  [7]  inter_arrival_stddev_ms  — std dev of inter-arrival times in ms
  [8]  is_hybrid_pqc            — 1 if hybrid PQC KEM used, 0 otherwise
  [9]  cert_age_days            — age of the server certificate in days
  [10] unique_dest_ports         — unique destination ports per source in last 1 min
  [11] bytes_per_packet_mean     — mean bytes per packet
  [12] handshake_duration_ms    — TLS handshake duration in milliseconds
  [13] resumption_flag           — 1 if TLS session resumption, 0 if full handshake
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from typing import Optional

import numpy as np

# ─── Feature Index Constants ──────────────────────────────────────────────────

IDX_BYTES_SENT = 0
IDX_BYTES_RECV = 1
IDX_DURATION_MS = 2
IDX_CIPHER_SUITE_ID = 3
IDX_TLS_VERSION = 4
IDX_SNI_ENTROPY = 5
IDX_PACKET_COUNT = 6
IDX_INTER_ARRIVAL_STDDEV = 7
IDX_IS_HYBRID_PQC = 8
IDX_CERT_AGE_DAYS = 9
IDX_UNIQUE_DEST_PORTS = 10
IDX_BYTES_PER_PACKET_MEAN = 11
IDX_HANDSHAKE_DURATION_MS = 12
IDX_RESUMPTION_FLAG = 13

FEATURE_DIM = 14
FEATURE_NAMES = [
    "bytes_sent_total",
    "bytes_recv_total",
    "duration_ms",
    "cipher_suite_id",
    "tls_version",
    "sni_entropy",
    "packet_count",
    "inter_arrival_stddev_ms",
    "is_hybrid_pqc",
    "cert_age_days",
    "unique_dest_ports_per_src_1min",
    "bytes_per_packet_mean",
    "handshake_duration_ms",
    "resumption_flag",
]

# ─── Cipher Suite Registry ────────────────────────────────────────────────────

# Maps cipher suite names to integer IDs for feature encoding.
# PQC cipher IDs use the 0x6000+ range.
CIPHER_SUITE_IDS: dict[str, int] = {
    # Classical
    "ECDHE-RSA-AES256-GCM-SHA384": 0x0035,
    "ECDHE-RSA-AES128-GCM-SHA256": 0x002F,
    "TLS_AES_256_GCM_SHA384": 0x1302,
    "TLS_AES_128_GCM_SHA256": 0x1301,
    "TLS_CHACHA20_POLY1305_SHA256": 0x1303,
    # PQC / Hybrid
    "X25519Kyber768Draft00": 0x6399,  # IANA draft value
    "ML-KEM-768": 0x6400,
    "kyber768": 0x6399,
    "MLKEM768": 0x6400,
}

# PQC cipher suite names (for is_hybrid_pqc feature)
PQC_CIPHER_NAMES: frozenset[str] = frozenset({
    "X25519Kyber768Draft00",
    "ML-KEM-768",
    "kyber768",
    "kyber1024",
    "MLKEM768",
    "x25519kyber768draft00",
})

# ─── TLS Version Encoding ─────────────────────────────────────────────────────

TLS_VERSION_IDS: dict[str, float] = {
    "TLSv1.0": 3.1,
    "TLSv1.1": 3.2,
    "TLSv1.2": 3.3,
    "TLSv1.3": 3.4,
    "TLS1.0": 3.1,
    "TLS1.1": 3.2,
    "TLS1.2": 3.3,
    "TLS1.3": 3.4,
}

# ─── Feature Vector Dataclass ─────────────────────────────────────────────────


@dataclass
class ConnectionFeatures:
    """Structured representation of per-connection TLS features."""

    bytes_sent: float = 0.0
    bytes_recv: float = 0.0
    duration_ms: float = 0.0
    cipher_suite: str = ""
    tls_version: str = "TLSv1.3"
    sni: str = ""
    packet_count: float = 0.0
    inter_arrival_times_ms: list[float] = field(default_factory=list)
    cert_age_days: float = 0.0
    unique_dest_ports: int = 1
    handshake_duration_ms: float = 0.0
    resumption: bool = False
    connection_id: str = ""

    def to_vector(self) -> np.ndarray:
        """Convert this ConnectionFeatures to a 14-dimensional numpy array."""
        vec = np.zeros(FEATURE_DIM, dtype=np.float32)
        vec[IDX_BYTES_SENT] = float(self.bytes_sent)
        vec[IDX_BYTES_RECV] = float(self.bytes_recv)
        vec[IDX_DURATION_MS] = float(self.duration_ms)
        vec[IDX_CIPHER_SUITE_ID] = float(
            CIPHER_SUITE_IDS.get(self.cipher_suite, 0)
        )
        vec[IDX_TLS_VERSION] = float(
            TLS_VERSION_IDS.get(self.tls_version, 3.4)
        )
        vec[IDX_SNI_ENTROPY] = float(shannon_entropy(self.sni))
        vec[IDX_PACKET_COUNT] = float(self.packet_count)
        vec[IDX_INTER_ARRIVAL_STDDEV] = float(
            float(np.std(self.inter_arrival_times_ms))
            if len(self.inter_arrival_times_ms) > 1
            else 0.0
        )
        vec[IDX_IS_HYBRID_PQC] = 1.0 if is_hybrid_pqc(self.cipher_suite) else 0.0
        vec[IDX_CERT_AGE_DAYS] = float(self.cert_age_days)
        vec[IDX_UNIQUE_DEST_PORTS] = float(self.unique_dest_ports)
        vec[IDX_BYTES_PER_PACKET_MEAN] = (
            float(self.bytes_sent + self.bytes_recv) / float(max(self.packet_count, 1))
        )
        vec[IDX_HANDSHAKE_DURATION_MS] = float(self.handshake_duration_ms)
        vec[IDX_RESUMPTION_FLAG] = 1.0 if self.resumption else 0.0

        # Guarantee no NaN values (fill with 0)
        vec = np.nan_to_num(vec, nan=0.0, posinf=0.0, neginf=0.0)
        assert len(vec) == FEATURE_DIM, f"Feature vector length must be {FEATURE_DIM}"
        return vec


# ─── Utility Functions ────────────────────────────────────────────────────────


def shannon_entropy(s: str) -> float:
    """Compute the Shannon entropy of a string in bits per character.

    Returns 0.0 for empty or single-character strings.
    Higher values indicate more randomness (e.g., DGA domains).
    """
    if not s or len(s) == 1:
        return 0.0
    freq: dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    entropy = 0.0
    for count in freq.values():
        p = count / n
        entropy -= p * math.log2(p)
    return entropy


def is_hybrid_pqc(cipher: str) -> bool:
    """Return True if the cipher suite uses hybrid PQC key exchange."""
    lower = cipher.lower()
    return (
        cipher in PQC_CIPHER_NAMES
        or "kyber" in lower
        or "mlkem" in lower
        or "ml-kem" in lower
        or "pqc" in lower
    )


def encode_cipher_id(cipher: str) -> int:
    """Return the integer cipher suite ID, or 0 if unknown."""
    return CIPHER_SUITE_IDS.get(cipher, 0)
