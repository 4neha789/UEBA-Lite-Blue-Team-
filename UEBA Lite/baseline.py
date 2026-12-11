"""Build per-user behavior baselines from historical normal training events."""

from __future__ import annotations

import json

import pandas as pd

from data_utils import (
    BASELINES_PATH,
    MODELS_DIR,
    load_logs,
    normal_event_mask,
    training_fingerprint,
    training_cutoff,
)

BASELINE_SCHEMA_VERSION = 4


def calculate_baselines(logs: pd.DataFrame, cutoff: pd.Timestamp) -> dict:
    """Calculate user behavior summaries using only normal events through cutoff."""
    normal_mask = normal_event_mask(logs)
    historical = logs.loc[normal_mask & (logs["timestamp"] <= cutoff)].copy()
    if historical.empty:
        raise ValueError("No normal historical events are available for baseline training.")
    historical["hour"] = historical["timestamp"].dt.hour
    user_stats: dict[str, dict] = {}
    for user_id, user_logs in historical.groupby("user_id"):
        observed_days = max(
            1,
            (user_logs["timestamp"].max().date() - user_logs["timestamp"].min().date()).days
            + 1,
        )
        failures = user_logs["login_status"].eq("failed")
        locations = user_logs["location"].value_counts()
        devices = user_logs["device"].value_counts()
        source_ips = user_logs.get(
            "source_ip", pd.Series(index=user_logs.index, dtype="object")
        ).dropna()
        source_ips = source_ips.loc[
            ~source_ips.astype(str).str.strip().str.lower().isin(
                {"", "unknown", "none", "nan"}
            )
        ]
        resources = user_logs.get(
            "resource", pd.Series(index=user_logs.index, dtype="object")
        ).dropna()
        resources = resources.loc[
            ~resources.astype(str).str.strip().str.lower().isin(
                {"", "unknown", "none", "nan"}
            )
        ]
        successful_sessions = pd.to_numeric(
            user_logs.get(
                "session_duration", pd.Series(index=user_logs.index, dtype="float64")
            ),
            errors="coerce",
        )
        successful_sessions = successful_sessions.loc[
            user_logs["login_status"].eq("success")
        ].dropna()
        role = str(user_logs["role"].iloc[0]) if "role" in user_logs else "unknown"
        department = (
            str(user_logs["department"].iloc[0]) if "department" in user_logs else "unknown"
        )
        user_stats[str(user_id)] = {
            "username": str(user_logs["username"].iloc[0]),
            "role": role,
            "department": department,
            "average_login_hour": round(float(user_logs["hour"].mean()), 2),
            "normal_hour_min": float(user_logs["hour"].quantile(0.05)),
            "normal_hour_max": float(user_logs["hour"].quantile(0.95)),
            "frequent_locations": locations.head(5).index.astype(str).tolist(),
            "frequent_devices": devices.head(5).index.astype(str).tolist(),
            "common_devices": devices.head(5).index.astype(str).tolist(),
            "known_locations": locations.index.astype(str).tolist(),
            "known_devices": devices.index.astype(str).tolist(),
            "frequent_ips": source_ips.value_counts().head(5).index.astype(str).tolist(),
            "common_ips": source_ips.value_counts().head(5).index.astype(str).tolist(),
            "known_ips": source_ips.astype(str).unique().tolist(),
            "frequent_resources": resources.value_counts().head(10).index.astype(str).tolist(),
            "common_resources": resources.value_counts().head(10).index.astype(str).tolist(),
            "average_daily_login_count": round(float(len(user_logs) / observed_days), 2),
            "average_session_duration": (
                round(float(successful_sessions.mean()), 2)
                if not successful_sessions.empty
                else None
            ),
            "failed_login_frequency": round(float(failures.mean()), 4),
            "training_event_count": int(len(user_logs)),
        }

    peer_groups: dict[tuple[str, str], list[dict]] = {}
    for stats in user_stats.values():
        if stats["role"].lower() in {"", "unknown", "none", "nan"}:
            continue
        if stats["department"].lower() in {"", "unknown", "none", "nan"}:
            continue
        key = (stats["role"], stats["department"])
        peer_groups.setdefault(key, []).append(stats)
    for peers in peer_groups.values():
        if len(peers) < 2:
            continue
        peer_median = float(
            pd.Series([peer["average_daily_login_count"] for peer in peers]).median()
        )
        for peer in peers:
            peer["peer_median_daily_login_count"] = round(peer_median, 2)

    return user_stats


def build_baselines() -> dict:
    logs = load_logs()
    cutoff = training_cutoff(logs)
    baselines = calculate_baselines(logs, cutoff)
    source_fingerprint = training_fingerprint(logs, cutoff)
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": BASELINE_SCHEMA_VERSION,
        "source_fingerprint": source_fingerprint,
        "training_cutoff": cutoff.isoformat(),
        "users": baselines,
    }
    BASELINES_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    print(
        f"Built baselines for {len(baselines)} users from events through "
        f"{cutoff.isoformat()} -> {BASELINES_PATH}"
    )
    return payload


if __name__ == "__main__":
    build_baselines()
