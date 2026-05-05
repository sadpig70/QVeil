"""
HNDL Anomaly Detection Model — IsolationForest on TLS metadata features.

Architecture:
  - Algorithm: scikit-learn IsolationForest
  - Features: 14-dimensional TLS connection feature vector (see extractor/features.py)
  - Threshold: decision_function < -0.1 → HNDL alert
  - Hyperparams: n_estimators=200, contamination=0.01, max_samples='auto'

Model lifecycle:
  1. Train on benign baseline traffic (no attack samples needed for training)
  2. Evaluate on synthetic HNDL test set (generate_dataset from synthetic_data.py)
  3. Serialize to hndl_model.pkl with joblib
  4. Load in ModelServer for inference
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import precision_score, recall_score, f1_score
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import Pipeline

# ─── Constants ────────────────────────────────────────────────────────────────

ALERT_THRESHOLD: float = -0.1
"""Decision function score below this value triggers an HNDL alert."""

MODEL_VERSION: str = "0.1.0"
"""Model artifact version."""

DEFAULT_MODEL_PATH: str = "hndl_model.pkl"
"""Default path for model serialization."""


# ─── Model Definition ─────────────────────────────────────────────────────────


def build_model(
    n_estimators: int = 200,
    contamination: float = 0.01,
    random_state: int = 42,
) -> Pipeline:
    """Build an IsolationForest pipeline with StandardScaler preprocessing.

    Args:
        n_estimators: Number of base estimators in the ensemble.
        contamination: Expected proportion of outliers in training set.
        random_state: Random seed for reproducibility.

    Returns:
        sklearn Pipeline with StandardScaler + IsolationForest.
    """
    return Pipeline([
        ("scaler", StandardScaler()),
        ("isolation_forest", IsolationForest(
            n_estimators=n_estimators,
            contamination=contamination,
            max_samples="auto",
            random_state=random_state,
            n_jobs=-1,
            warm_start=False,
        )),
    ])


# ─── Training ─────────────────────────────────────────────────────────────────


class HndlModelTrainer:
    """Trains and evaluates the HNDL IsolationForest model."""

    def __init__(
        self,
        n_estimators: int = 200,
        contamination: float = 0.01,
        alert_threshold: float = ALERT_THRESHOLD,
        random_state: int = 42,
    ) -> None:
        self.alert_threshold = alert_threshold
        self.model = build_model(n_estimators, contamination, random_state)
        self.metrics: dict = {}

    def fit(self, X_benign: np.ndarray) -> "HndlModelTrainer":
        """Train the model on benign traffic baseline.

        IsolationForest is trained only on benign data; it learns what is
        'normal' and flags deviations as anomalies.

        Args:
            X_benign: float32 ndarray of shape (n, 14) — benign feature vectors.

        Returns:
            self (for method chaining)
        """
        if X_benign.shape[1] != 14:
            raise ValueError(f"Expected 14 features, got {X_benign.shape[1]}")
        self.model.fit(X_benign)
        return self

    def evaluate(
        self,
        X_test: np.ndarray,
        y_test: np.ndarray,
    ) -> dict:
        """Evaluate the model on a labeled test set.

        Args:
            X_test: float32 ndarray of shape (n, 14).
            y_test: int ndarray of shape (n,) — 0=benign, 1=attack.

        Returns:
            dict with precision, recall, f1, threshold, n_alerts.
        """
        scores = self.model.decision_function(X_test)
        y_pred = (scores < self.alert_threshold).astype(int)

        precision = float(precision_score(y_test, y_pred, zero_division=0))
        recall = float(recall_score(y_test, y_pred, zero_division=0))
        f1 = float(f1_score(y_test, y_pred, zero_division=0))
        n_alerts = int(y_pred.sum())

        self.metrics = {
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1": round(f1, 4),
            "threshold": self.alert_threshold,
            "n_alerts": n_alerts,
            "n_test_samples": len(y_test),
            "n_attack_samples": int(y_test.sum()),
            "model_version": MODEL_VERSION,
        }
        return self.metrics

    def score(self, X: np.ndarray) -> np.ndarray:
        """Return anomaly scores for a batch of feature vectors.

        Lower scores indicate higher anomaly likelihood.
        Scores below alert_threshold trigger HNDL alerts.

        Args:
            X: float32 ndarray of shape (n, 14).

        Returns:
            float32 ndarray of shape (n,) — anomaly scores.
        """
        return self.model.decision_function(X)

    def predict_alert(self, X: np.ndarray) -> np.ndarray:
        """Return boolean alert predictions for a batch of feature vectors.

        Args:
            X: float32 ndarray of shape (n, 14).

        Returns:
            bool ndarray of shape (n,) — True if HNDL alert triggered.
        """
        scores = self.score(X)
        return scores < self.alert_threshold

    def save(self, path: str = DEFAULT_MODEL_PATH) -> None:
        """Serialize the trained model to disk using joblib.

        Args:
            path: Output file path for the model artifact.
        """
        artifact = {
            "model": self.model,
            "alert_threshold": self.alert_threshold,
            "metrics": self.metrics,
            "model_version": MODEL_VERSION,
        }
        joblib.dump(artifact, path)
        print(f"Model saved to {path}")

        # Also save metrics as JSON for inspection
        metrics_path = str(Path(path).with_suffix(".metrics.json"))
        with open(metrics_path, "w") as f:
            json.dump(self.metrics, f, indent=2)
        print(f"Metrics saved to {metrics_path}")

    @classmethod
    def load(cls, path: str = DEFAULT_MODEL_PATH) -> "HndlModelTrainer":
        """Load a serialized model artifact.

        Args:
            path: Path to the joblib-serialized model artifact.

        Returns:
            HndlModelTrainer with the loaded model.
        """
        artifact = joblib.load(path)
        trainer = cls.__new__(cls)
        trainer.model = artifact["model"]
        trainer.alert_threshold = artifact["alert_threshold"]
        trainer.metrics = artifact.get("metrics", {})
        return trainer
