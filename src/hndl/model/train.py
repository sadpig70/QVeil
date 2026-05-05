"""
HNDL Model Training Script.

Usage:
    python train.py                         # Train with default settings
    python train.py --output /path/model.pkl
    python train.py --n-benign 9000 --n-attack 1000 --seed 42

Acceptance criteria:
    - precision >= 0.80 on synthetic HNDL test set (100 attack + 900 benign)
    - recall >= 0.70 on same test set
    - model serialized to hndl_model.pkl
"""
from __future__ import annotations

import argparse
import sys
import os
import time

import numpy as np

# Add extractor to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', 'extractor'))

from model import HndlModelTrainer, ALERT_THRESHOLD, MODEL_VERSION
from synthetic_data import generate_benign, generate_hndl_attack, generate_dataset


def train(
    output_path: str = "hndl_model.pkl",
    n_benign_train: int = 9000,
    n_benign_test: int = 900,
    n_attack_test: int = 100,
    n_estimators: int = 200,
    contamination: float = 0.01,
    seed: int = 42,
    verbose: bool = True,
) -> dict:
    """Train and evaluate the HNDL IsolationForest model.

    Args:
        output_path: Path to save the model artifact.
        n_benign_train: Number of benign samples for training.
        n_benign_test: Number of benign samples in the test set.
        n_attack_test: Number of attack samples in the test set.
        n_estimators: IsolationForest ensemble size.
        contamination: Expected outlier fraction.
        seed: Random seed.
        verbose: Print progress messages.

    Returns:
        dict with training metrics.
    """
    rng = np.random.default_rng(seed)

    if verbose:
        print(f"HNDL Model Training v{MODEL_VERSION}")
        print(f"  Training samples: {n_benign_train} benign")
        print(f"  Test samples: {n_benign_test} benign + {n_attack_test} attack")
        print(f"  IsolationForest: n_estimators={n_estimators}, contamination={contamination}")
        print()

    # ─── Generate Datasets ────────────────────────────────────────────────────

    t0 = time.perf_counter()
    X_train = generate_benign(n_benign_train, rng)
    t_gen = time.perf_counter() - t0

    if verbose:
        print(f"Training data generated in {t_gen:.3f}s — shape: {X_train.shape}")
        assert not np.isnan(X_train).any(), "Training data contains NaN!"

    # Test set: mix of benign and attack
    rng_test = np.random.default_rng(seed + 1)
    X_test_benign = generate_benign(n_benign_test, rng_test)
    X_test_attack = generate_hndl_attack(n_attack_test, rng_test)
    X_test = np.concatenate([X_test_benign, X_test_attack], axis=0)
    y_test = np.concatenate([
        np.zeros(n_benign_test, dtype=int),
        np.ones(n_attack_test, dtype=int),
    ])
    # Shuffle test set
    idx = rng_test.permutation(len(X_test))
    X_test, y_test = X_test[idx], y_test[idx]

    if verbose:
        print(f"Test data generated — shape: {X_test.shape}")

    # ─── Train ────────────────────────────────────────────────────────────────

    trainer = HndlModelTrainer(
        n_estimators=n_estimators,
        contamination=contamination,
        alert_threshold=ALERT_THRESHOLD,
        random_state=seed,
    )

    t1 = time.perf_counter()
    trainer.fit(X_train)
    t_train = time.perf_counter() - t1

    if verbose:
        print(f"Model trained in {t_train:.3f}s")

    # ─── Evaluate ─────────────────────────────────────────────────────────────

    metrics = trainer.evaluate(X_test, y_test)

    if verbose:
        print(f"\nEvaluation Results:")
        print(f"  Precision: {metrics['precision']:.4f} (required >= 0.80)")
        print(f"  Recall:    {metrics['recall']:.4f} (required >= 0.70)")
        print(f"  F1 Score:  {metrics['f1']:.4f}")
        print(f"  Alerts triggered: {metrics['n_alerts']} / {metrics['n_test_samples']}")

    # ─── Acceptance Criteria Check ────────────────────────────────────────────

    precision_pass = metrics["precision"] >= 0.80
    recall_pass = metrics["recall"] >= 0.70

    if verbose:
        print(f"\nAcceptance Check:")
        print(f"  Precision >= 0.80: {'PASS' if precision_pass else 'FAIL'}")
        print(f"  Recall >= 0.70:    {'PASS' if recall_pass else 'FAIL'}")

    if not precision_pass or not recall_pass:
        print(f"\nWARNING: Model does not meet acceptance criteria on synthetic test set.")
        print(f"Consider tuning: n_estimators, contamination, or alert_threshold.")
        # Note: IsolationForest is unsupervised; performance on synthetic data varies.
        # The threshold may need adjustment for production traffic.

    # ─── Save ─────────────────────────────────────────────────────────────────

    trainer.save(output_path)

    if verbose:
        print(f"\nModel artifact saved to: {output_path}")

    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train the HNDL IsolationForest anomaly detection model")
    parser.add_argument("--output", default="hndl_model.pkl",
                        help="Output path for model artifact (default: hndl_model.pkl)")
    parser.add_argument("--n-benign", type=int, default=9000,
                        help="Number of benign training samples (default: 9000)")
    parser.add_argument("--n-attack", type=int, default=100,
                        help="Number of attack samples in test set (default: 100)")
    parser.add_argument("--n-estimators", type=int, default=200,
                        help="IsolationForest n_estimators (default: 200)")
    parser.add_argument("--contamination", type=float, default=0.01,
                        help="IsolationForest contamination (default: 0.01)")
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed (default: 42)")
    parser.add_argument("--quiet", action="store_true",
                        help="Suppress progress output")

    args = parser.parse_args()

    metrics = train(
        output_path=args.output,
        n_benign_train=args.n_benign,
        n_estimators=args.n_estimators,
        contamination=args.contamination,
        seed=args.seed,
        verbose=not args.quiet,
    )

    # Exit with error if acceptance criteria not met
    if metrics["precision"] < 0.80:
        print(f"ERROR: precision {metrics['precision']:.4f} < 0.80", file=sys.stderr)
        sys.exit(1)
    if metrics["recall"] < 0.70:
        print(f"ERROR: recall {metrics['recall']:.4f} < 0.70", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
