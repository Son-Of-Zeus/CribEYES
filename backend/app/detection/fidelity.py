"""
Fidelity scoring for anomaly windows.

Multi-factor score combining:
- 60% normalized PyOD anomaly score
- 20% event count (log scale)
- 20% auth failure ratio boost
"""

from __future__ import annotations

import math
from typing import Any

import numpy as np


def compute_fidelity_score(
    anomaly_score: float,
    event_count: int,
    auth_failure_ratio: float,
) -> float:
    """
    Compute a composite fidelity score for an anomaly window.

    The fidelity score combines multiple signals to determine how likely
    a window is to represent a genuine security anomaly vs. noise.

    Formula:
        - 60% normalized PyOD anomaly score (already in [0, 1])
        - 20% event count factor (log-scaled, normalized)
        - 20% auth failure ratio (directly, max 1.0)

    Args:
        anomaly_score: Normalized PyOD anomaly score in [0, 1]
        event_count: Number of events in the window
        auth_failure_ratio: Ratio of auth failures to total events [0, 1]

    Returns:
        Fidelity score in [0, 1]
    """
    # Normalize event count using log scale (diminishing returns for large counts)
    # Using log10(event_count + 1) / log10(max_expected_events + 1)
    # Assuming max reasonable events per 5-min window is ~10000
    max_events = 10000.0
    event_count_factor = min(math.log10(event_count + 1) / math.log10(max_events + 1), 1.0)

    # Combine factors with weights
    fidelity = (
        0.60 * anomaly_score +
        0.20 * event_count_factor +
        0.20 * min(auth_failure_ratio, 1.0)
    )

    return float(np.clip(fidelity, 0.0, 1.0))


def compute_fidelity_for_window(
    anomaly_score: float,
    event_count: int,
    entities: dict[str, Any],
) -> float:
    """
    Compute fidelity score with automatic auth failure ratio extraction.

    Args:
        anomaly_score: Normalized PyOD anomaly score
        event_count: Number of events in window
        entities: Window entities dict with optional 'auth_failure_ratio' key

    Returns:
        Fidelity score in [0, 1]
    """
    auth_failure_ratio = entities.get("auth_failure_ratio", 0.0)
    return compute_fidelity_score(anomaly_score, event_count, auth_failure_ratio)
