"""Leakage-conscious feature preparation for authentication events."""

from __future__ import annotations

import pandas as pd
import numpy as np
from sklearn.compose import ColumnTransformer
from sklearn.preprocessing import OneHotEncoder, StandardScaler

NUMERIC_FEATURES = [
    "hour_sin",
    "hour_cos",
    "day_of_week",
    "is_weekend",
    "failed_attempts",
    "session_duration",
]
CATEGORICAL_FEATURES = ["user_id", "location", "device", "login_status"]


def prepare_features(logs: pd.DataFrame) -> pd.DataFrame:
    """Parse timestamps and create stable numeric/categorical ML inputs."""
    frame = logs.copy()
    timestamps = pd.to_datetime(frame["timestamp"], errors="coerce", utc=True)
    frame["hour"] = timestamps.dt.hour.fillna(0)
    frame["day_of_week"] = timestamps.dt.dayofweek.fillna(0)
    frame["is_weekend"] = (frame["day_of_week"] >= 5).astype(int)
    radians = 2 * 3.141592653589793 * frame["hour"] / 24
    result = pd.DataFrame(index=frame.index)
    result["hour_sin"] = np.sin(radians)
    result["hour_cos"] = np.cos(radians)
    result["day_of_week"] = frame["day_of_week"]
    result["is_weekend"] = frame["is_weekend"]
    result["failed_attempts"] = pd.to_numeric(
        frame.get("failed_attempts", 0), errors="coerce"
    )
    result["session_duration"] = pd.to_numeric(
        frame.get("session_duration", 0), errors="coerce"
    )
    for column in CATEGORICAL_FEATURES:
        result[column] = frame[column].fillna("unknown").astype(str)
    result[NUMERIC_FEATURES] = result[NUMERIC_FEATURES].fillna(0)
    return result[NUMERIC_FEATURES + CATEGORICAL_FEATURES]


def make_preprocessor() -> ColumnTransformer:
    """Fit encoders/scalers on training data only; unseen categories are supported."""
    return ColumnTransformer(
        transformers=[
            ("numeric", StandardScaler(), NUMERIC_FEATURES),
            (
                "categorical",
                OneHotEncoder(handle_unknown="ignore"),
                CATEGORICAL_FEATURES,
            ),
        ],
        remainder="drop",
    )
