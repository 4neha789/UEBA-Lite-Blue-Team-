"""Train/load Isolation Forest and combine its findings with behavior rules."""

from __future__ import annotations

import argparse
import json

import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline

from alerts import save_alerts
from baseline import BASELINE_SCHEMA_VERSION
from data_utils import (
    BASELINES_PATH,
    DATA_DIR,
    MODEL_PATH,
    MODELS_DIR,
    RESULTS_PATH,
    load_logs,
    normal_event_mask,
    training_cutoff,
    training_fingerprint,
)
from geo import distance_km, save_travel_report, trusted_coordinates
from preprocessing import make_preprocessor, prepare_features
from risk_scoring import explain_risk, score_risk

DETECTION_SIGNALS = tuple(
    [
        "unusual_login_time",
        "new_location",
        "new_device",
        "new_ip",
        "login_burst",
        "excessive_failed_attempts",
        "brute_force",
        "password_spraying",
        "impossible_travel",
        "privilege_escalation",
        "suspicious_session_change",
        "lateral_movement",
        "dormant_account_abuse",
        "excessive_data_download",
        "suspicious_ip_activity",
        "unauthorized_resource_access",
        "peer_group_deviation",
    ]
)


def _present(value) -> bool:
    return pd.notna(value) and str(value).strip().lower() not in {
        "",
        "unknown",
        "none",
        "nan",
    }


def _as_bool(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def _number(event: pd.Series, *columns: str) -> float | None:
    for column in columns:
        value = event.get(column)
        if value is not None and pd.notna(value):
            number = pd.to_numeric(value, errors="coerce")
            if pd.notna(number):
                return float(number)
    return None


def detect_behavior_rules(logs: pd.DataFrame, baselines: dict) -> pd.DataFrame:
    """Derive explainable event signals; optional telemetry is never inferred."""
    required = {"timestamp", "user_id", "login_status"}
    missing = required.difference(logs.columns)
    if missing:
        raise ValueError(f"Detection events are missing columns: {', '.join(sorted(missing))}")
    if logs.empty:
        return pd.DataFrame(columns=DETECTION_SIGNALS)

    events = logs.copy()
    events["_original_position"] = range(len(events))
    events["timestamp"] = pd.to_datetime(
        events["timestamp"], errors="coerce", utc=True, format="mixed"
    )
    if events["timestamp"].isna().any():
        raise ValueError("Detection events contain invalid or missing timestamps.")
    defaults = {
        "username": "unknown",
        "source_ip": "unknown",
        "location": "unknown",
        "device": "unknown",
        "login_status": "unknown",
        "failed_attempts": 0,
    }
    for column, default in defaults.items():
        if column not in events:
            events[column] = default
    events["failed_attempts"] = pd.to_numeric(
        events["failed_attempts"], errors="coerce"
    ).fillna(0)
    events = events.sort_values(
        ["timestamp", "_original_position"], kind="mergesort"
    ).reset_index(drop=True)
    users = baselines.get("users", baselines)
    events["login_hour"] = events["timestamp"].dt.hour
    signal_rows = []
    recent_events: dict[str, list[pd.Timestamp]] = {}
    recent_failures: dict[str, list[pd.Timestamp]] = {}
    failed_by_ip: dict[str, list[tuple[pd.Timestamp, str]]] = {}
    recent_user_activity: dict[str, list[pd.Timestamp]] = {}
    recent_servers: dict[str, list[tuple[pd.Timestamp, str]]] = {}
    last_success: dict[str, pd.Timestamp] = {}
    previous_coordinates: dict[str, tuple[pd.Timestamp, tuple[float, float]]] = {}
    session_origins: dict[tuple[str, str], tuple[pd.Timestamp, str]] = {}
    for _, event in events.iterrows():
        user_id = str(event["user_id"])
        baseline = users.get(user_id, {})
        timestamp = event["timestamp"]
        login_hour = int(event["login_hour"])
        hour_min = float(baseline.get("normal_hour_min", 0))
        hour_max = float(baseline.get("normal_hour_max", 23))
        user_events = recent_events.setdefault(user_id, [])
        user_events[:] = [stamp for stamp in user_events if (timestamp - stamp).total_seconds() < 60]
        user_events.append(timestamp)
        activity = recent_user_activity.setdefault(user_id, [])
        activity[:] = [stamp for stamp in activity if (timestamp - stamp).total_seconds() < 86400]
        activity.append(timestamp)
        user_failures = recent_failures.setdefault(user_id, [])
        user_failures[:] = [
            stamp for stamp in user_failures if (timestamp - stamp).total_seconds() < 600
        ]
        source_ip = str(event["source_ip"])
        ip_failures = failed_by_ip.setdefault(source_ip, [])
        ip_failures[:] = [
            item for item in ip_failures if (timestamp - item[0]).total_seconds() < 600
        ]
        failed = str(event["login_status"]).lower() == "failed"
        if failed:
            user_failures.append(timestamp)
            ip_failures.append((timestamp, user_id))

        known_locations = baseline.get("known_locations", baseline.get("frequent_locations", []))
        known_devices = baseline.get("known_devices", baseline.get("frequent_devices", []))
        known_ips = baseline.get("known_ips", baseline.get("frequent_ips", []))
        signals = {
            "unusual_login_time": login_hour < hour_min or login_hour > hour_max,
            "new_location": _present(event["location"])
            and bool(known_locations)
            and event["location"] not in known_locations,
            "new_device": _present(event["device"])
            and bool(known_devices)
            and event["device"] not in known_devices,
            "new_ip": _present(source_ip)
            and bool(known_ips)
            and source_ip not in known_ips,
            "login_burst": len(user_events) >= 5,
            "excessive_failed_attempts": (
                int(event["failed_attempts"]) >= 5 or len(user_failures) >= 5
            ),
            "brute_force": sum(1 for _, failed_user in ip_failures if failed_user == user_id) >= 5,
            "password_spraying": len({failed_user for _, failed_user in ip_failures}) >= 5,
        }

        coordinates = trusted_coordinates(event)
        previous = previous_coordinates.get(user_id)
        signals["impossible_travel"] = False
        if coordinates is not None and previous is not None:
            previous_time, previous_location = previous
            elapsed_hours = (timestamp - previous_time).total_seconds() / 3600
            if elapsed_hours > 0:
                speed_kmh = distance_km(previous_location, coordinates) / elapsed_hours
                signals["impossible_travel"] = speed_kmh > 900
        if coordinates is not None and str(event["login_status"]).lower() == "success":
            previous_coordinates[user_id] = (timestamp, coordinates)

        event_type = str(event.get("event_type", "")).strip().lower()
        signals["privilege_escalation"] = (
            _as_bool(event.get("privilege_change", False))
            or event_type in {"privilege_change", "privilege_escalation", "role_change", "admin_action"}
        )
        session_id = event.get("session_id")
        signals["suspicious_session_change"] = _as_bool(
            event.get("session_changed", event.get("session_change", False))
        )
        if _present(session_id) and _present(source_ip):
            session_key = (user_id, str(session_id))
            previous_session = session_origins.get(session_key)
            if previous_session is not None:
                previous_time, previous_ip = previous_session
                if (
                    source_ip != previous_ip
                    and (timestamp - previous_time).total_seconds() <= 8 * 3600
                ):
                    signals["suspicious_session_change"] = True
            session_origins[session_key] = (timestamp, source_ip)

        target = event.get("server_id", event.get("destination_host"))
        user_servers = recent_servers.setdefault(user_id, [])
        user_servers[:] = [
            item for item in user_servers if (timestamp - item[0]).total_seconds() < 600
        ]
        if _present(target):
            user_servers.append((timestamp, str(target)))
        signals["lateral_movement"] = len({server for _, server in user_servers}) >= 3

        previously_active = last_success.get(user_id)
        signals["dormant_account_abuse"] = (
            str(event["login_status"]).lower() == "success"
            and previously_active is not None
            and (timestamp - previously_active).total_seconds() >= 30 * 86400
        )
        if str(event["login_status"]).lower() == "success":
            last_success[user_id] = timestamp

        download_bytes = _number(event, "download_bytes", "bytes_downloaded", "bytes_transferred")
        download_count = _number(event, "download_count", "files_downloaded")
        is_download = any(word in event_type for word in ("download", "export"))
        signals["excessive_data_download"] = (
            (is_download and download_bytes is not None and download_bytes >= 50_000_000)
            or (is_download and download_count is not None and download_count >= 20)
        )
        authorization = event.get("is_authorized", event.get("authorized"))
        authorization_status = str(event.get("authorization_status", "")).lower()
        signals["unauthorized_resource_access"] = (
            (authorization is not None and pd.notna(authorization) and not _as_bool(authorization))
            or authorization_status in {"denied", "unauthorized", "forbidden"}
        )
        reputation = _number(event, "ip_reputation_score", "threat_score")
        signals["suspicious_ip_activity"] = (
            _as_bool(event.get("ip_threat", False))
            or (reputation is not None and reputation >= 80)
        )
        peer_median = baseline.get("peer_median_daily_login_count")
        signals["peer_group_deviation"] = (
            peer_median is not None
            and float(peer_median) > 0
            and len(activity) >= 5
            and len(activity) > float(peer_median) * 3
        )
        signal_rows.append(signals)
    signals = pd.DataFrame(signal_rows, columns=DETECTION_SIGNALS)
    signals["_original_position"] = events["_original_position"].to_numpy()
    return (
        signals.sort_values("_original_position")
        .drop(columns="_original_position")
        .reset_index(drop=True)
    )


def _data_fingerprint(logs: pd.DataFrame, cutoff: pd.Timestamp) -> str:
    source_hash = training_fingerprint(logs, cutoff)
    return f"{source_hash}:{cutoff.isoformat()}"


def _load_baselines(cutoff: pd.Timestamp, source_fingerprint: str) -> dict:
    if not BASELINES_PATH.exists():
        raise FileNotFoundError("User baselines are missing. Run `python baseline.py` first.")
    payload = json.loads(BASELINES_PATH.read_text(encoding="utf-8"))
    if payload.get("schema_version") != BASELINE_SCHEMA_VERSION:
        raise ValueError("User baselines are outdated. Run `python baseline.py` again.")
    if payload.get("source_fingerprint") != source_fingerprint:
        raise ValueError("User baselines are stale. Rebuild them from the current log file.")
    if pd.Timestamp(payload["training_cutoff"]) != cutoff:
        raise ValueError("Baselines are stale. Run `python baseline.py` again.")
    return payload


def train_or_load_model(logs: pd.DataFrame, cutoff: pd.Timestamp, retrain: bool = False):
    fingerprint = _data_fingerprint(logs, cutoff)
    if MODEL_PATH.exists() and not retrain:
        saved = joblib.load(MODEL_PATH)
        if saved.get("data_fingerprint") == fingerprint:
            print(f"Loaded existing Isolation Forest model from {MODEL_PATH}")
            return saved["pipeline"]
    normal_mask = normal_event_mask(logs)
    train_logs = logs.loc[normal_mask & (logs["timestamp"] <= cutoff)]
    if len(train_logs) < 20:
        raise ValueError("Not enough normal historical events to train the anomaly model.")
    pipeline = Pipeline(
        [
            ("preprocessor", make_preprocessor()),
            (
                "model",
                IsolationForest(
                    n_estimators=200,
                    contamination=0.04,
                    random_state=42,
                    n_jobs=-1,
                ),
            ),
        ]
    )
    pipeline.fit(prepare_features(train_logs))
    MODELS_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump({"pipeline": pipeline, "data_fingerprint": fingerprint}, MODEL_PATH)
    print(f"Trained and saved Isolation Forest model to {MODEL_PATH}")
    return pipeline


def run_detection(retrain: bool = False) -> pd.DataFrame:
    logs = load_logs()
    current_cutoff = training_cutoff(logs)
    baseline_is_current = False
    cutoff = current_cutoff
    if BASELINES_PATH.exists():
        baseline_payload = json.loads(BASELINES_PATH.read_text(encoding="utf-8"))
        if (
            not retrain
            and baseline_payload.get("schema_version") == BASELINE_SCHEMA_VERSION
        ):
            saved_cutoff = pd.Timestamp(baseline_payload["training_cutoff"])
            source_fingerprint = training_fingerprint(logs, saved_cutoff)
            baseline_is_current = (
                baseline_payload.get("source_fingerprint") == source_fingerprint
            )
            if baseline_is_current:
                cutoff = saved_cutoff
    if not baseline_is_current:
        from baseline import build_baselines

        build_baselines()
        cutoff = training_cutoff(logs)
    source_fingerprint = training_fingerprint(logs, cutoff)
    baselines = _load_baselines(cutoff, source_fingerprint)
    pipeline = train_or_load_model(logs, cutoff, retrain=retrain)
    features = prepare_features(logs)
    anomaly_labels = pipeline.predict(features)
    anomaly_scores = pipeline.decision_function(features)
    events = logs.copy()
    events["anomaly_label"] = anomaly_labels
    events["anomaly_score"] = anomaly_scores
    rule_signals = detect_behavior_rules(events, baselines)
    for signal in rule_signals:
        events[signal] = rule_signals[signal].to_numpy()
    scores, levels, reasons_list, explanations = [], [], [], []
    for _, event in events.iterrows():
        signals = {signal: bool(event[signal]) for signal in rule_signals.columns}
        is_anomaly = event["anomaly_label"] == -1
        score, level = score_risk(
            signals,
            is_anomaly=is_anomaly,
        )
        reasons = [signal.replace("_", " ") for signal, active in signals.items() if active]
        if is_anomaly:
            reasons.append("ML anomaly")
        scores.append(score)
        levels.append(level)
        reasons_list.append("; ".join(reasons) if reasons else "No notable deviations")
        explanations.append(explain_risk(signals, is_anomaly=is_anomaly))
    events["risk_score"] = scores
    events["risk_level"] = levels
    events["detection_reasons"] = reasons_list
    events["risk_factors"] = explanations
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    events.to_csv(RESULTS_PATH, index=False)
    save_travel_report(events)
    alerts = save_alerts(events)
    print(
        f"Analyzed {len(events):,} events; {int((events['risk_score'] >= 60).sum())} "
        f"high-risk events and {len(alerts)} alerts -> {RESULTS_PATH}"
    )
    return events


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--retrain", action="store_true", help="Force model retraining.")
    args = parser.parse_args()
    run_detection(retrain=args.retrain)


if __name__ == "__main__":
    main()
