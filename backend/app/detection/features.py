"""
Feature extraction module for Stage 2 of the CRIBEyes pipeline.

Uses tsfresh for time-series feature extraction from event windows.
"""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any

import numpy as np
import pandas as pd
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from tsfresh import extract_features
from tsfresh.feature_extraction import EfficientFCParameters

from backend.app.db.models import Event
from backend.app.db.store import get_session

logger = logging.getLogger(__name__)


def load_events_as_dataframe_sync(session: AsyncSession) -> pd.DataFrame:
    """
    Synchronous helper to load all events from DB into a pandas DataFrame.

    This runs inside an executor to avoid blocking the event loop.
    """
    # Note: This is called via run_in_executor, so we need to handle the async session carefully
    # We'll use a sync approach by creating a new query and fetching all results
    raise NotImplementedError("Use load_events_as_dataframe() instead")


async def load_events_as_dataframe() -> pd.DataFrame:
    """
    Query all events from the database into a pandas DataFrame.

    Returns:
        DataFrame with all events from the 'events' table
    """
    logger.info("Loading events from database...")

    async with get_session() as session:
        result = await session.execute(select(Event))
        events = result.scalars().all()

    if not events:
        logger.warning("No events found in database")
        return pd.DataFrame()

    # Convert to list of dicts for DataFrame creation
    records = []
    for event in events:
        records.append({
            "event_id": event.event_id,
            "timestamp": event.timestamp,
            "event_kind": event.event_kind,
            "event_category": event.event_category,
            "event_action": event.event_action,
            "event_severity": event.event_severity,
            "source_ip": event.source_ip,
            "source_port": event.source_port,
            "destination_ip": event.destination_ip,
            "destination_port": event.destination_port,
            "user_name": event.user_name,
            "host_name": event.host_name,
            "host_os_name": event.host_os_name,
            "process_name": event.process_name,
            "network_bytes": event.network_bytes,
            "threat_indicator_type": event.threat_indicator_type,
            "raw": event.raw,
            "sourcetype": event.sourcetype,
            "ingestion_batch_id": event.ingestion_batch_id,
            "labels": event.labels,
        })

    df = pd.DataFrame(records)

    # Ensure timestamp is datetime
    if "timestamp" in df.columns and not pd.api.types.is_datetime64_any_dtype(df["timestamp"]):
        df["timestamp"] = pd.to_datetime(df["timestamp"])

    logger.info(f"Loaded {len(df)} events from database")
    return df


def bucket_into_windows(df: pd.DataFrame, window_minutes: int = 5) -> pd.DataFrame:
    """
    Group events into time windows by flooring timestamps.

    Args:
        df: DataFrame with 'timestamp' column
        window_minutes: Window size in minutes (default 5)

    Returns:
        DataFrame with added 'window_id' column
    """
    if df.empty:
        return df

    df = df.copy()

    # Drop events with unparseable timestamps — they can't participate
    # in time-windowed analysis.
    nat_mask = df["timestamp"].isna()
    if nat_mask.any():
        logger.warning(f"Dropping {nat_mask.sum()} events with missing timestamps")
        df = df[~nat_mask]

    if df.empty:
        return df

    # Floor timestamps to create windows
    df["window_start"] = df["timestamp"].dt.floor(f"{window_minutes}min")

    # Create integer window IDs by factorizing unique window starts
    window_ids, _ = pd.factorize(df["window_start"], sort=True)
    df["window_id"] = window_ids

    logger.info(f"Bucketed events into {df['window_id'].nunique()} windows ({window_minutes}-minute windows)")

    return df


def prepare_tsfresh_dataframe(df: pd.DataFrame) -> pd.DataFrame:
    """
    Reshape DataFrame to tsfresh long format.

    tsfresh expects columns: [id, time, value1, value2, ...]
    where 'id' is the window identifier and 'time' is the relative timestamp.

    Args:
        df: DataFrame with window_id and timestamp columns

    Returns:
        DataFrame in tsfresh long format
    """
    if df.empty:
        return pd.DataFrame()

    df = df.copy()

    # Calculate time offset within each window (in seconds from window start)
    time_delta = (df["timestamp"] - df["window_start"]).dt.total_seconds().fillna(0)
    df["time"] = time_delta.astype(int)

    # Rename window_id to 'id' for tsfresh
    df["id"] = df["window_id"]

    # Select columns for tsfresh (only numeric columns)
    tsfresh_cols = ["id", "time"]

    # Add numeric event features — force to float to avoid object dtype
    numeric_features = ["event_severity", "network_bytes", "source_port", "destination_port"]
    for col in numeric_features:
        if col in df.columns:
            df[col] = pd.to_numeric(df[col], errors="coerce").fillna(0).astype(float)
            tsfresh_cols.append(col)

    return df[tsfresh_cols]


def extract_window_metadata(df: pd.DataFrame) -> pd.DataFrame:
    """
    Extract per-window metadata including entities and counts.

    Args:
        df: DataFrame with window_id and related columns

    Returns:
        DataFrame indexed by window_id with metadata columns
    """
    if df.empty:
        return pd.DataFrame()

    grouped = df.groupby("window_id")

    # Basic aggregations
    metadata = pd.DataFrame({
        "window_start": grouped["window_start"].first(),
        "window_end": grouped["timestamp"].max(),
        "event_count": grouped["event_id"].count(),
    })

    # Extract unique entities per window
    def get_unique_list(series):
        return list(series.dropna().unique())

    metadata["users"] = grouped["user_name"].apply(get_unique_list)
    metadata["ips"] = grouped["source_ip"].apply(get_unique_list)
    metadata["hosts"] = grouped["host_name"].apply(get_unique_list)

    # Auth failure ratio
    auth_failures = df[df["event_action"] == "login_failure"].groupby("window_id").size()
    total_events = grouped.size()
    metadata["auth_failure_ratio"] = (auth_failures / total_events).fillna(0.0)

    # Sourcetypes seen in window
    metadata["sourcetypes"] = grouped["sourcetype"].apply(get_unique_list)

    # Event categories and actions (needed for kill chain phase inference)
    metadata["event_categories"] = grouped["event_category"].apply(get_unique_list)
    metadata["event_actions"] = grouped["event_action"].apply(get_unique_list)

    return metadata


async def run_feature_extraction(
    window_minutes: int = 5,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """
    Full feature extraction pipeline.

    Pipeline:
        1. Load events from DB
        2. Bucket into time windows
        3. Prepare tsfresh format
        4. Extract features using EfficientFCParameters
        5. Fill NaN values
        6. Extract window metadata

    Args:
        window_minutes: Size of each time window in minutes

    Returns:
        Tuple of (feature_matrix, window_metadata)
        - feature_matrix: DataFrame with tsfresh features per window
        - window_metadata: DataFrame with entity and timing info per window
    """
    logger.info(f"Starting feature extraction with {window_minutes}-minute windows...")

    # Step 1: Load events
    df = await load_events_as_dataframe()

    if df.empty:
        logger.warning("No events to process")
        return pd.DataFrame(), pd.DataFrame()

    # Step 2: Bucket into windows
    df = bucket_into_windows(df, window_minutes)

    # Step 3: Extract metadata (before tsfresh transformation)
    window_metadata = extract_window_metadata(df)

    # Step 4: Prepare tsfresh format
    tsfresh_df = prepare_tsfresh_dataframe(df)

    if tsfresh_df.empty:
        logger.warning("No valid data for tsfresh feature extraction")
        return pd.DataFrame(), window_metadata

    # Step 5: Extract features with tsfresh
    # Use n_jobs=1 to avoid fork issues in async context
    # Run in executor to avoid blocking event loop
    def _extract():
        settings = EfficientFCParameters()
        # Remove very slow features
        settings.pop("fft_coefficient", None)

        return extract_features(
            tsfresh_df,
            column_id="id",
            column_sort="time",
            default_fc_parameters=settings,
            n_jobs=1,  # Single thread to avoid fork issues
            disable_progressbar=True,
            show_warnings=False,
        )

    logger.info("Running tsfresh feature extraction...")
    loop = asyncio.get_running_loop()
    feature_matrix = await loop.run_in_executor(None, _extract)

    # Step 6: Replace inf and NaN values
    feature_matrix = feature_matrix.replace([np.inf, -np.inf], np.nan).fillna(0.0)

    logger.info(f"Extracted {feature_matrix.shape[1]} features for {feature_matrix.shape[0]} windows")

    return feature_matrix, window_metadata
