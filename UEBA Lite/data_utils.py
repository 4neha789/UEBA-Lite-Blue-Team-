"""Shared paths and data-loading helpers for UEBA Lite."""

from __future__ import annotations

import hashlib
from pathlib import Path

import pandas as pd

ROOT_DIR = Path(__file__).resolve().parent
DATA_DIR = ROOT_DIR / "data"
MODELS_DIR = ROOT_DIR / "models"
LOGS_PATH = DATA_DIR / "authentication_logs.csv"
BASELINES_PATH = MODELS_DIR / "user_baselines.json"
MODEL_PATH = MODELS_DIR / "isolation_forest.joblib"
RESULTS_PATH = DATA_DIR / "detection_results.csv"
ALERTS_PATH = DATA_DIR / "security_alerts.csv"
GEO_REPORT_PATH = DATA_DIR / "geo_travel_report.csv"


def load_logs(path: Path = LOGS_PATH) -> pd.DataFrame:
    """Load and normalize authentication events, raising useful errors."""
    if not path.exists():
        raise FileNotFoundError(
            f"Authentication logs not found at {path}. Run `python data_generator.py` first."
        )
    logs = pd.read_csv(path)
    required = {
        "timestamp",
        "user_id",
        "username",
        "source_ip",
        "location",
        "device",
        "login_status",
        "failed_attempts",
        "session_duration",
    }
    missing = required.difference(logs.columns)
    if missing:
        raise ValueError(f"Authentication logs are missing columns: {', '.join(sorted(missing))}")
    logs["timestamp"] = pd.to_datetime(
        logs["timestamp"], errors="coerce", utc=True, format="mixed"
    )
    logs = logs.dropna(subset=["timestamp", "user_id"]).copy()
    logs["user_id"] = logs["user_id"].astype(str)
    logs["username"] = logs["username"].fillna(logs["user_id"]).astype(str)
    for column in ("source_ip", "location", "device", "login_status"):
        logs[column] = logs[column].fillna("unknown").astype(str)
    logs["login_status"] = logs["login_status"].str.lower()
    logs["failed_attempts"] = pd.to_numeric(logs["failed_attempts"], errors="coerce").fillna(0)
    logs["session_duration"] = pd.to_numeric(logs["session_duration"], errors="coerce").fillna(0)
    return logs.sort_values("timestamp").reset_index(drop=True)


def normal_event_mask(logs: pd.DataFrame) -> pd.Series:
    """Return true for normal rows, treating missing/unrecognized labels as normal."""
    if "is_suspicious" not in logs:
        return pd.Series(True, index=logs.index)
    labels = logs["is_suspicious"]
    if pd.api.types.is_bool_dtype(labels):
        suspicious = labels.fillna(False)
    else:
        suspicious = labels.fillna(False).astype(str).str.strip().str.lower().isin(
            {"true", "1", "yes"}
        )
    return ~suspicious


def training_cutoff(logs: pd.DataFrame) -> pd.Timestamp:
    """Choose a temporal split from normal records only, avoiding future-data leakage."""
    normal = logs.loc[normal_event_mask(logs)]
    if len(normal) < 2:
        raise ValueError("At least two normal events are required to create a training split.")
    cutoff = normal["timestamp"].quantile(0.8)
    if pd.isna(cutoff):
        raise ValueError("Could not determine a training cutoff from the event timestamps.")
    return pd.Timestamp(cutoff)


def training_fingerprint(logs: pd.DataFrame, cutoff: pd.Timestamp) -> str:
    """Fingerprint only normal training rows, so new scored events do not retrain models."""
    training = logs.loc[
        normal_event_mask(logs) & (logs["timestamp"] <= cutoff)
    ].copy()
    hashed_rows = pd.util.hash_pandas_object(training, index=False).values.tobytes()
    return hashlib.sha256(hashed_rows).hexdigest()
