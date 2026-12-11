"""Create a reproducible synthetic authentication dataset for UEBA Lite."""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone

import numpy as np
import pandas as pd

from data_utils import DATA_DIR, LOGS_PATH

SEED = 42
REFERENCE_TIME = datetime(2025, 1, 1, 12, tzinfo=timezone.utc)
USER_PROFILES = [
    ("u001", "alex.morgan", "New York, US", "Windows laptop", (8, 10)),
    ("u002", "jamie.chen", "Toronto, CA", "MacBook", (9, 11)),
    ("u003", "sam.patel", "London, UK", "Windows laptop", (7, 9)),
    ("u004", "taylor.reed", "Berlin, DE", "Linux workstation", (9, 12)),
    ("u005", "casey.lee", "Singapore, SG", "MacBook", (10, 13)),
    ("u006", "jordan.kim", "Seoul, KR", "Android phone", (8, 11)),
    ("u007", "morgan.ali", "Dubai, AE", "Windows laptop", (11, 14)),
    ("u008", "riley.garcia", "Madrid, ES", "iPhone", (8, 10)),
    ("u009", "drew.wilson", "Sydney, AU", "MacBook", (9, 12)),
    ("u010", "avery.brown", "Chicago, US", "Windows laptop", (7, 10)),
    ("u011", "quinn.davis", "Amsterdam, NL", "Linux workstation", (8, 11)),
    ("u012", "skyler.jones", "Vancouver, CA", "iPad", (10, 12)),
]
USER_IPS = [
    "198.51.100.10",
    "198.51.100.22",
    "203.0.113.31",
    "203.0.113.44",
    "192.0.2.18",
    "192.0.2.27",
]


def generate_dataset(seed: int = SEED) -> pd.DataFrame:
    """Generate 1,200 normal events plus explicit, labeled attack-like examples."""
    rng = np.random.default_rng(seed)
    now = REFERENCE_TIME
    first_day = now - timedelta(days=120)
    records: list[dict] = []

    def add_event(
        profile: tuple,
        timestamp: datetime,
        *,
        location: str | None = None,
        device: str | None = None,
        status: str = "success",
        failed_attempts: int = 0,
        suspicious: bool = False,
        scenario: str = "normal",
    ) -> None:
        user_id, username, home, normal_device, _ = profile
        records.append(
            {
                "timestamp": timestamp.isoformat(),
                "user_id": user_id,
                "username": username,
                "source_ip": str(rng.choice(USER_IPS)),
                "location": location or home,
                "device": device or normal_device,
                "login_status": status,
                "failed_attempts": failed_attempts,
                "session_duration": int(rng.integers(120, 14400)) if status == "success" else 0,
                "is_suspicious": suspicious,
                "scenario": scenario,
            }
        )

    for profile in USER_PROFILES:
        user_id, _, _, _, (hour_start, hour_end) = profile
        for _ in range(100):
            day_offset = int(rng.integers(0, 115))
            day = first_day + timedelta(days=day_offset)
            hour = int(rng.integers(hour_start, hour_end + 1))
            minute = int(rng.integers(0, 60))
            timestamp = day.replace(hour=hour, minute=minute)
            status = "failed" if rng.random() < 0.035 else "success"
            add_event(
                profile,
                timestamp,
                status=status,
                failed_attempts=1 if status == "failed" else 0,
            )

    profile_by_id = {profile[0]: profile for profile in USER_PROFILES}
    suspicious_start = now + timedelta(hours=1)
    add_event(
        profile_by_id["u001"],
        suspicious_start.replace(hour=3),
        suspicious=True,
        scenario="midnight_login",
    )
    add_event(
        profile_by_id["u002"],
        suspicious_start + timedelta(minutes=7),
        location="Lagos, NG",
        suspicious=True,
        scenario="new_location",
    )
    add_event(
        profile_by_id["u003"],
        suspicious_start + timedelta(minutes=13),
        device="Unknown Linux device",
        suspicious=True,
        scenario="new_device",
    )
    burst_start = suspicious_start + timedelta(hours=2)
    for attempt in range(15):
        add_event(
            profile_by_id["u004"],
            burst_start + timedelta(seconds=attempt * 3),
            status="failed" if attempt < 8 else "success",
            failed_attempts=1,
            suspicious=True,
            scenario="login_burst",
        )
    failure_start = suspicious_start + timedelta(hours=4)
    for attempt in range(6):
        add_event(
            profile_by_id["u005"],
            failure_start + timedelta(minutes=attempt * 2),
            status="failed",
            failed_attempts=attempt + 1,
            suspicious=True,
            scenario="consecutive_failures",
        )

    return (
        pd.DataFrame.from_records(records)
        .sort_values("timestamp")
        .reset_index(drop=True)
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=SEED, help="Random seed (default: 42).")
    args = parser.parse_args()
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    logs = generate_dataset(args.seed)
    logs.to_csv(LOGS_PATH, index=False)
    print(f"Wrote {len(logs):,} events for {logs['user_id'].nunique()} users to {LOGS_PATH}")
    print(f"Synthetic suspicious events: {int(logs['is_suspicious'].sum())}")


if __name__ == "__main__":
    main()
