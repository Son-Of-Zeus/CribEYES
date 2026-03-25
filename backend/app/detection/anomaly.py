"""
Anomaly detection using PyOD (Isolation Forest).

Stage 2 of the CRIBEyes pipeline: detect anomalous time windows
using unsupervised anomaly detection.
"""

from __future__ import annotations

import logging
import uuid
from typing import Any

import numpy as np
import pandas as pd
from pyod.models.iforest import IForest

from backend.app.config import settings
from backend.app.db.store import batch_insert_anomaly_windows
from backend.app.detection.fidelity import compute_fidelity_for_window

logger = logging.getLogger(__name__)


def run_isolation_forest(
    feature_matrix: pd.DataFrame,
    contamination: float | None = None,
    n_estimators: int | None = None,
) -> tuple[np.ndarray, np.ndarray, float]:
    """
    Run Isolation Forest anomaly detection on feature matrix.

    Uses PyOD's IForest implementation which is optimized for anomaly detection
    and provides standardized anomaly scores.

    Args:
        feature_matrix: DataFrame of features (windows x features)
        contamination: Expected proportion of anomalies (default from config)
        n_estimators: Number of trees in forest (default from config)

    Returns:
        Tuple of (predictions, scores, threshold)
        - predictions: Array of 0/1 (0=normal, 1=anomaly)
        - scores: Array of anomaly scores
        - threshold: Decision threshold used
    """
    contamination = contamination or settings.contamination
    n_estimators = n_estimators or settings.n_estimators

    logger.info(
        f"Running Isolation Forest: contamination={contamination}, "
        f"n_estimators={n_estimators}"
    )

    if feature_matrix.empty:
        logger.warning("Empty feature matrix, returning empty results")
        return np.array([]), np.array([]), 0.0

    # Ensure we only use numeric columns
    X = feature_matrix.select_dtypes(include=[np.number]).values

    if X.shape[0] < 2:
        logger.warning("Insufficient samples for anomaly detection (need >= 2)")
        return np.array([]), np.array([]), 0.0

    model = IForest(
        contamination=contamination,
        random_state=42,
        n_estimators=n_estimators,
    )

    model.fit(X)

    predictions = model.labels_  # 0 = normal, 1 = anomaly
    scores = model.decision_scores_
    threshold = model.threshold_

    # Normalize scores to [0, 1] range for fidelity scoring
    if len(scores) > 0:
        min_score, max_score = scores.min(), scores.max()
        if max_score > min_score:
            normalized_scores = (scores - min_score) / (max_score - min_score)
        else:
            normalized_scores = np.zeros_like(scores)
    else:
        normalized_scores = scores

    num_anomalies = int(predictions.sum())
    logger.info(
        f"Detection complete: {num_anomalies} anomalies detected out of "
        f"{len(predictions)} windows (threshold={threshold:.4f})"
    )

    return predictions, normalized_scores, threshold


def normalize_scores(scores: np.ndarray) -> np.ndarray:
    """
    Normalize anomaly scores to [0, 1] range.

    Args:
        scores: Raw anomaly scores from PyOD

    Returns:
        Normalized scores in [0, 1]
    """
    if len(scores) == 0:
        return scores

    min_score, max_score = scores.min(), scores.max()
    if max_score > min_score:
        return (scores - min_score) / (max_score - min_score)
    return np.zeros_like(scores)


async def detect_and_store_anomalies(
    feature_matrix: pd.DataFrame,
    window_metadata: pd.DataFrame,
    fidelity_threshold: float | None = None,
) -> list[str]:
    """
    Run anomaly detection and store all windows to database.

    Args:
        feature_matrix: DataFrame with tsfresh features per window
        window_metadata: DataFrame with entity/timing info per window
        fidelity_threshold: Minimum fidelity score to consider as anomaly

    Returns:
        List of window_ids that passed fidelity threshold (high-confidence anomalies)
    """
    fidelity_threshold = fidelity_threshold or settings.fidelity_threshold

    logger.info("Starting anomaly detection and storage...")

    if feature_matrix.empty or window_metadata.empty:
        logger.warning("Empty input data, no anomalies to detect")
        return []

    # Run Isolation Forest
    predictions, normalized_scores, threshold = run_isolation_forest(feature_matrix)

    if len(predictions) == 0:
        logger.warning("No predictions generated")
        return []

    # Build window records for database
    window_records = []
    high_confidence_ids = []

    for idx, (window_id, row) in enumerate(window_metadata.iterrows()):
        if idx >= len(predictions):
            break

        # Build entities dict (includes categories/actions for kill chain inference)
        entities = {
            "users": row.get("users", []),
            "ips": row.get("ips", []),
            "hosts": row.get("hosts", []),
            "auth_failure_ratio": float(row.get("auth_failure_ratio", 0.0)),
            "event_categories": row.get("event_categories", []),
            "event_actions": row.get("event_actions", []),
        }

        # Compute fidelity score
        anomaly_score = float(normalized_scores[idx])
        event_count = int(row.get("event_count", 0))
        fidelity_score = compute_fidelity_for_window(
            anomaly_score=anomaly_score,
            event_count=event_count,
            entities=entities,
        )

        # Primary: IForest flags it as anomaly. Secondary: fidelity above noise floor.
        is_iforest_anomaly = bool(predictions[idx] == 1) if idx < len(predictions) else False
        is_anomaly = is_iforest_anomaly and fidelity_score >= fidelity_threshold

        # Build feature dict from feature_matrix
        if window_id in feature_matrix.index:
            features = feature_matrix.loc[window_id].to_dict()
        else:
            # Use integer index if window_id not in index
            features = feature_matrix.iloc[idx].to_dict() if idx < len(feature_matrix) else {}

        # Convert numpy types to Python types for JSON serialization
        features = {k: float(v) if isinstance(v, (np.floating, np.integer)) else v
                   for k, v in features.items()}

        # Generate a stable UUID for this window so high_confidence_ids
        # match the DB records (the ORM default would generate a different one)
        db_window_id = str(uuid.uuid4())

        # Convert pandas Timestamps to Python datetime for SQLAlchemy
        def _to_pydatetime(val):
            if pd.isna(val):
                return None
            if hasattr(val, "to_pydatetime"):
                return val.to_pydatetime()
            return val

        record = {
            "window_id": db_window_id,
            "window_start": _to_pydatetime(row.get("window_start")),
            "window_end": _to_pydatetime(row.get("window_end")),
            "event_count": event_count,
            "anomaly_score": anomaly_score,
            "fidelity_score": fidelity_score,
            "is_anomaly": is_anomaly,
            "entities": entities,
            "features": features,
            "sourcetypes": row.get("sourcetypes", []),
        }

        window_records.append(record)

        if is_anomaly:
            high_confidence_ids.append(db_window_id)

    # Batch insert all windows
    await batch_insert_anomaly_windows(window_records)

    logger.info(
        f"Stored {len(window_records)} windows ({len(high_confidence_ids)} high-confidence anomalies)"
    )

    return high_confidence_ids
