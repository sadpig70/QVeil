"""
FeatureExtractor — extracts 14-dimensional feature vectors from Envoy TLS access logs.

Input: Envoy JSON access log lines (stdin, file, or list of dicts).
Output: numpy ndarray of shape (N, 14).

Usage:
    from extractor import FeatureExtractor
    extractor = FeatureExtractor()
    vectors = extractor.extract_batch(log_lines)   # list[dict] -> np.ndarray (N, 14)

Envoy access log format (JSON):
    {
        "start_time": "2026-05-03T10:00:00.000Z",
        "bytes_sent": 4096,
        "bytes_received": 1024,
        "duration": 150,
        "tls_cipher": "X25519Kyber768Draft00",
        "tls_version": "TLSv1.3",
        "requested_server_name": "api.example.com",
        "upstream_transport_failure_reason": null
    }
"""
from __future__ import annotations

import json
import time
from typing import Generator, Iterable, TextIO

import numpy as np

from features import (
    FEATURE_DIM,
    ConnectionFeatures,
    encode_cipher_id,
    is_hybrid_pqc,
    shannon_entropy,
)


class FeatureExtractor:
    """Extracts 14-dimensional feature vectors from Envoy JSON access log lines."""

    def __init__(self, default_cert_age_days: float = 30.0) -> None:
        """
        Args:
            default_cert_age_days: Fallback cert age when not present in log.
        """
        self.default_cert_age_days = default_cert_age_days

    def extract(self, log_line: dict) -> np.ndarray:
        """Extract a single 14-dimensional feature vector from one log line.

        Args:
            log_line: Parsed Envoy JSON access log entry as a dict.

        Returns:
            numpy float32 array of shape (14,). No NaN values.
        """
        cf = ConnectionFeatures(
            bytes_sent=float(log_line.get("bytes_sent", 0) or 0),
            bytes_recv=float(log_line.get("bytes_received", 0) or 0),
            duration_ms=float(log_line.get("duration", 0) or 0),
            cipher_suite=log_line.get("tls_cipher", "") or "",
            tls_version=log_line.get("tls_version", "TLSv1.3") or "TLSv1.3",
            sni=log_line.get("requested_server_name", "") or "",
            packet_count=float(log_line.get("packet_count", 0) or 0),
            inter_arrival_times_ms=self._parse_inter_arrivals(log_line),
            cert_age_days=float(
                log_line.get("cert_age_days", self.default_cert_age_days) or self.default_cert_age_days
            ),
            unique_dest_ports=int(log_line.get("unique_dest_ports", 1) or 1),
            handshake_duration_ms=float(log_line.get("handshake_duration_ms", 0) or 0),
            resumption=bool(log_line.get("tls_session_reused", False)),
            connection_id=log_line.get("x_forwarded_for", "") or "",
        )
        return cf.to_vector()

    def _parse_inter_arrivals(self, log_line: dict) -> list[float]:
        """Extract inter-arrival times from log line if available."""
        raw = log_line.get("inter_arrival_times_ms")
        if isinstance(raw, list):
            return [float(x) for x in raw if x is not None]
        # Estimate from duration and packet count
        duration = float(log_line.get("duration", 0) or 0)
        packets = float(log_line.get("packet_count", 0) or 0)
        if packets > 1 and duration > 0:
            mean_iat = duration / (packets - 1)
            return [mean_iat] * max(1, int(packets - 1))
        return [0.0]

    def extract_batch(self, log_lines: Iterable[dict]) -> np.ndarray:
        """Extract feature vectors for a batch of log lines.

        Args:
            log_lines: Iterable of parsed Envoy JSON access log dicts.

        Returns:
            numpy float32 array of shape (N, 14). Never contains NaN.
        """
        vectors = [self.extract(line) for line in log_lines]
        if not vectors:
            return np.empty((0, FEATURE_DIM), dtype=np.float32)
        result = np.stack(vectors, axis=0)
        assert result.shape[1] == FEATURE_DIM, f"Expected {FEATURE_DIM} features, got {result.shape[1]}"
        assert not np.isnan(result).any(), "Feature matrix must not contain NaN values"
        return result

    def extract_from_jsonl(self, stream: TextIO) -> np.ndarray:
        """Extract features from a JSONL (newline-delimited JSON) stream.

        Args:
            stream: File-like object containing one JSON log line per line.

        Returns:
            numpy float32 array of shape (N, 14).
        """
        def gen_lines() -> Generator[dict, None, None]:
            for raw_line in stream:
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    yield json.loads(raw_line)
                except json.JSONDecodeError:
                    continue  # skip malformed lines

        return self.extract_batch(gen_lines())

    def extract_from_file(self, path: str) -> np.ndarray:
        """Extract features from a JSONL file.

        Args:
            path: Filesystem path to the JSONL access log file.

        Returns:
            numpy float32 array of shape (N, 14).
        """
        with open(path, "r", encoding="utf-8") as f:
            return self.extract_from_jsonl(f)

    def benchmark(self, n: int = 10_000, seed: int = 42) -> dict:
        """Benchmark feature extraction performance.

        Generates `n` synthetic log lines and times the extraction.

        Args:
            n: Number of log lines to process.
            seed: Random seed for reproducibility.

        Returns:
            dict with keys: n, elapsed_sec, lines_per_sec.
        """
        rng = np.random.default_rng(seed)
        ciphers = ["X25519Kyber768Draft00", "TLS_AES_256_GCM_SHA384", "ECDHE-RSA-AES256-GCM-SHA384"]
        versions = ["TLSv1.3", "TLSv1.2"]
        snis = ["api.example.com", "auth.example.com", "data.example.com"]

        log_lines = [
            {
                "bytes_sent": int(rng.integers(100, 100_000)),
                "bytes_received": int(rng.integers(100, 50_000)),
                "duration": int(rng.integers(10, 5_000)),
                "tls_cipher": ciphers[i % len(ciphers)],
                "tls_version": versions[i % len(versions)],
                "requested_server_name": snis[i % len(snis)],
                "packet_count": int(rng.integers(5, 200)),
                "handshake_duration_ms": float(rng.uniform(1.0, 50.0)),
            }
            for i in range(n)
        ]

        start = time.perf_counter()
        vectors = self.extract_batch(log_lines)
        elapsed = time.perf_counter() - start

        assert vectors.shape == (n, FEATURE_DIM), f"Expected ({n}, {FEATURE_DIM}), got {vectors.shape}"
        assert not np.isnan(vectors).any(), "Benchmark produced NaN values"

        return {
            "n": n,
            "elapsed_sec": round(elapsed, 4),
            "lines_per_sec": int(n / elapsed) if elapsed > 0 else 0,
        }


# ─── CLI Entry Point ──────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "benchmark":
        extractor = FeatureExtractor()
        result = extractor.benchmark(n=10_000)
        print(f"Benchmark: {result['n']} lines in {result['elapsed_sec']}s "
              f"({result['lines_per_sec']:,} lines/sec)")
        print(f"Requirement: 10k lines < 2s — {'PASS' if result['elapsed_sec'] < 2.0 else 'FAIL'}")
    else:
        extractor = FeatureExtractor()
        vectors = extractor.extract_from_jsonl(sys.stdin)
        print(f"Extracted {vectors.shape[0]} feature vectors of dimension {vectors.shape[1]}")
        np.save(sys.stdout.buffer if hasattr(sys.stdout, "buffer") else sys.stdout, vectors)
