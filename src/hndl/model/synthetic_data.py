"""
Synthetic dataset generator for HNDL (Harvest-Now-Decrypt-Later) training.

Generates two classes of TLS connection feature vectors:
  - benign: normal API traffic patterns
  - hndl_attack: bulk capture patterns consistent with HNDL adversarial behavior

HNDL attack signature characteristics:
  - Very high bytes_sent_total (bulk data exfiltration)
  - Long connection duration (sustained capture)
  - Low SNI entropy (attacker targets specific domains)
  - Low unique_dest_ports_per_src (concentrated targeting)
  - NOT is_hybrid_pqc (attacker targets classical TLS preferentially)
  - High packet_count with low inter-arrival variance (steady stream capture)
"""
from __future__ import annotations

import numpy as np
from numpy.random import Generator as RNG

# Import feature index constants
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'extractor'))

from features import (
    IDX_BYTES_SENT, IDX_BYTES_RECV, IDX_DURATION_MS, IDX_CIPHER_SUITE_ID,
    IDX_TLS_VERSION, IDX_SNI_ENTROPY, IDX_PACKET_COUNT, IDX_INTER_ARRIVAL_STDDEV,
    IDX_IS_HYBRID_PQC, IDX_CERT_AGE_DAYS, IDX_UNIQUE_DEST_PORTS,
    IDX_BYTES_PER_PACKET_MEAN, IDX_HANDSHAKE_DURATION_MS, IDX_RESUMPTION_FLAG,
    FEATURE_DIM,
)


def generate_benign(n: int, rng: RNG | None = None) -> np.ndarray:
    """Generate n benign TLS connection feature vectors.

    Models normal API gateway traffic:
      - Moderate byte counts (typical REST API calls)
      - Short-to-medium duration
      - High SNI entropy (diverse domain access)
      - Multiple destination ports
      - Mix of PQC and classical ciphers
      - Frequent session resumption

    Returns:
        float32 ndarray of shape (n, 14). No NaN values.
    """
    if rng is None:
        rng = np.random.default_rng(42)

    X = np.zeros((n, FEATURE_DIM), dtype=np.float32)

    # bytes_sent: 100 bytes to 500 KB per request (log-normal)
    X[:, IDX_BYTES_SENT] = rng.lognormal(mean=8.0, sigma=2.0, size=n).clip(100, 5_000_000)
    # bytes_recv: similar scale
    X[:, IDX_BYTES_RECV] = rng.lognormal(mean=7.5, sigma=2.0, size=n).clip(100, 2_000_000)
    # duration_ms: 10ms to 5s
    X[:, IDX_DURATION_MS] = rng.exponential(scale=500, size=n).clip(10, 30_000)
    # cipher_suite_id: mix of 0x1301, 0x1302, 0x6399 (PQC hybrid)
    cipher_choices = np.array([0x1301, 0x1302, 0x1303, 0x6399], dtype=np.float32)
    cipher_probs = np.array([0.25, 0.25, 0.20, 0.30])  # 30% PQC hybrid
    X[:, IDX_CIPHER_SUITE_ID] = rng.choice(cipher_choices, size=n, p=cipher_probs)
    # tls_version: mostly 3.4 (TLS 1.3)
    X[:, IDX_TLS_VERSION] = rng.choice([3.3, 3.4], size=n, p=[0.05, 0.95])
    # sni_entropy: 2.5-4.5 bits (normal domain names)
    X[:, IDX_SNI_ENTROPY] = rng.normal(loc=3.5, scale=0.5, size=n).clip(1.0, 5.0)
    # packet_count: 5-200 packets
    X[:, IDX_PACKET_COUNT] = rng.lognormal(mean=3.5, sigma=1.2, size=n).clip(5, 500)
    # inter_arrival_stddev: 0-100ms
    X[:, IDX_INTER_ARRIVAL_STDDEV] = rng.exponential(scale=20, size=n).clip(0, 500)
    # is_hybrid_pqc: 1 if cipher is 0x6399
    X[:, IDX_IS_HYBRID_PQC] = (X[:, IDX_CIPHER_SUITE_ID] == 0x6399).astype(np.float32)
    # cert_age_days: 0-365 days
    X[:, IDX_CERT_AGE_DAYS] = rng.uniform(0, 365, size=n)
    # unique_dest_ports: 1-20 (diverse API endpoints)
    X[:, IDX_UNIQUE_DEST_PORTS] = rng.integers(1, 20, size=n).astype(np.float32)
    # bytes_per_packet_mean: computed from bytes/packets
    total_bytes = X[:, IDX_BYTES_SENT] + X[:, IDX_BYTES_RECV]
    X[:, IDX_BYTES_PER_PACKET_MEAN] = total_bytes / np.maximum(X[:, IDX_PACKET_COUNT], 1)
    # handshake_duration_ms: 1-50ms
    X[:, IDX_HANDSHAKE_DURATION_MS] = rng.exponential(scale=8, size=n).clip(0.5, 200)
    # resumption_flag: 40% of connections resume
    X[:, IDX_RESUMPTION_FLAG] = rng.choice([0.0, 1.0], size=n, p=[0.60, 0.40])

    # Ensure no NaN
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    return X


def generate_hndl_attack(n: int, rng: RNG | None = None) -> np.ndarray:
    """Generate n HNDL attack feature vectors.

    Models bulk TLS traffic capture by an adversary:
      - Very high bytes_sent + bytes_recv (bulk capture)
      - Very long duration (sustained interception)
      - Low SNI entropy (targeting specific hosts)
      - Low unique_dest_ports (concentrated attack)
      - Not hybrid PQC (attacker prefers classical TLS)
      - High packet count, low inter-arrival variance (steady stream)
      - No session resumption (new connections capture full handshakes)

    Returns:
        float32 ndarray of shape (n, 14). No NaN values.
    """
    if rng is None:
        rng = np.random.default_rng(1337)

    X = np.zeros((n, FEATURE_DIM), dtype=np.float32)

    # bytes_sent: very high — bulk data capture (1MB to 100MB)
    X[:, IDX_BYTES_SENT] = rng.lognormal(mean=14.0, sigma=1.5, size=n).clip(1_000_000, 500_000_000)
    # bytes_recv: also high
    X[:, IDX_BYTES_RECV] = rng.lognormal(mean=13.5, sigma=1.5, size=n).clip(500_000, 200_000_000)
    # duration_ms: very long — sustained capture sessions (10min to 4h)
    X[:, IDX_DURATION_MS] = rng.lognormal(mean=13.0, sigma=1.0, size=n).clip(600_000, 14_400_000)
    # cipher_suite_id: classical only (not PQC) — attacker targets classical TLS
    classical_ciphers = np.array([0x1301, 0x1302, 0x0035, 0x002F], dtype=np.float32)
    X[:, IDX_CIPHER_SUITE_ID] = rng.choice(classical_ciphers, size=n)
    # tls_version: mix (attacker captures any TLS version)
    X[:, IDX_TLS_VERSION] = rng.choice([3.3, 3.4], size=n, p=[0.60, 0.40])
    # sni_entropy: LOW — targeting specific domains (1.0-2.5 bits)
    X[:, IDX_SNI_ENTROPY] = rng.normal(loc=1.8, scale=0.4, size=n).clip(0.5, 3.0)
    # packet_count: very high — continuous stream capture
    X[:, IDX_PACKET_COUNT] = rng.lognormal(mean=8.0, sigma=1.0, size=n).clip(1000, 1_000_000)
    # inter_arrival_stddev: LOW — steady capture (attacker uses fixed-rate capture)
    X[:, IDX_INTER_ARRIVAL_STDDEV] = rng.exponential(scale=2, size=n).clip(0, 10)
    # is_hybrid_pqc: 0 — attacker avoids PQC
    X[:, IDX_IS_HYBRID_PQC] = np.zeros(n, dtype=np.float32)
    # cert_age_days: older certs preferred (past expiry threshold)
    X[:, IDX_CERT_AGE_DAYS] = rng.uniform(300, 730, size=n)
    # unique_dest_ports: LOW — concentrated targeting (1-3 ports)
    X[:, IDX_UNIQUE_DEST_PORTS] = rng.integers(1, 4, size=n).astype(np.float32)
    # bytes_per_packet_mean: high (bulk transfer)
    total_bytes = X[:, IDX_BYTES_SENT] + X[:, IDX_BYTES_RECV]
    X[:, IDX_BYTES_PER_PACKET_MEAN] = total_bytes / np.maximum(X[:, IDX_PACKET_COUNT], 1)
    # handshake_duration_ms: longer (full handshakes only — no resumption)
    X[:, IDX_HANDSHAKE_DURATION_MS] = rng.exponential(scale=30, size=n).clip(5, 500)
    # resumption_flag: 0 — always full handshake (capture full key exchange)
    X[:, IDX_RESUMPTION_FLAG] = np.zeros(n, dtype=np.float32)

    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
    return X


def generate_dataset(
    n_benign: int = 9000,
    n_attack: int = 1000,
    seed: int = 42,
) -> tuple[np.ndarray, np.ndarray]:
    """Generate a labeled dataset for HNDL model training and evaluation.

    Args:
        n_benign: Number of benign samples.
        n_attack: Number of HNDL attack samples.
        seed: Random seed for reproducibility.

    Returns:
        Tuple of (X, y) where:
          X: float32 ndarray of shape (n_benign + n_attack, 14)
          y: int ndarray of shape (n_benign + n_attack,), 0=benign, 1=attack
    """
    rng = np.random.default_rng(seed)
    X_benign = generate_benign(n_benign, rng)
    X_attack = generate_hndl_attack(n_attack, rng)
    X = np.concatenate([X_benign, X_attack], axis=0)
    y = np.concatenate([np.zeros(n_benign, dtype=int), np.ones(n_attack, dtype=int)])

    # Shuffle
    idx = rng.permutation(len(X))
    return X[idx].astype(np.float32), y[idx]
