"""Local persistence for dashboard settings, incident triage, and audit events."""

from __future__ import annotations

import csv
import json
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pandas as pd

from data_utils import DATA_DIR

SETTINGS_PATH = DATA_DIR / "dashboard_settings.json"
INCIDENT_STATE_PATH = DATA_DIR / "incident_triage.json"
AUDIT_LOG_PATH = DATA_DIR / "audit_log.csv"

DEFAULT_ALERT_MINIMUM_RISK = 60
INCIDENT_STATUSES = ("Open", "In progress", "Resolved")
AUDIT_COLUMNS = ("timestamp", "session_id", "actor", "action", "resource")


def _read_json_object(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Local dashboard state is invalid JSON: {path}") from exc
    if not isinstance(payload, dict):
        raise ValueError(f"Local dashboard state must be a JSON object: {path}")
    return payload


def _write_json_object(path: Path, payload: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w",
            encoding="utf-8",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as temporary_file:
            temporary_path = Path(temporary_file.name)
            json.dump(payload, temporary_file, indent=2)
            temporary_file.write("\n")
        temporary_path.replace(path)
    finally:
        if temporary_path is not None and temporary_path.exists():
            temporary_path.unlink()


def _validate_alert_minimum_risk(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= 100:
        raise ValueError("Alert minimum risk must be a whole number from 0 to 100.")
    return value


def load_dashboard_settings(path: Path = SETTINGS_PATH) -> dict[str, int]:
    payload = _read_json_object(path)
    value = payload.get("alert_minimum_risk", DEFAULT_ALERT_MINIMUM_RISK)
    return {"alert_minimum_risk": _validate_alert_minimum_risk(value)}


def save_dashboard_settings(
    settings: dict[str, object], path: Path = SETTINGS_PATH
) -> dict[str, int]:
    value = _validate_alert_minimum_risk(settings.get("alert_minimum_risk"))
    normalized = {"alert_minimum_risk": value}
    _write_json_object(path, normalized)
    return normalized


def load_incident_states(path: Path = INCIDENT_STATE_PATH) -> dict[str, dict[str, str]]:
    payload = _read_json_object(path)
    incidents: dict[str, dict[str, str]] = {}
    for alert_id, incident in payload.items():
        if not isinstance(incident, dict):
            raise ValueError(f"Incident state for {alert_id} must be a JSON object.")
        status = incident.get("status", "Open")
        notes = incident.get("notes", "")
        updated_at = incident.get("updated_at", "")
        if status not in INCIDENT_STATUSES:
            raise ValueError(f"Incident {alert_id} has an unsupported status: {status}.")
        if not isinstance(notes, str) or not isinstance(updated_at, str):
            raise ValueError(f"Incident state for {alert_id} contains invalid text fields.")
        incidents[str(alert_id)] = {
            "status": status,
            "notes": notes,
            "updated_at": updated_at,
        }
    return incidents


def save_incident_state(
    alert_id: str,
    status: str,
    notes: str,
    path: Path = INCIDENT_STATE_PATH,
) -> dict[str, str]:
    if not alert_id.strip():
        raise ValueError("Incident alert ID cannot be empty.")
    if status not in INCIDENT_STATUSES:
        raise ValueError(f"Unsupported incident status: {status}.")
    if not isinstance(notes, str) or len(notes) > 5000:
        raise ValueError("Incident notes must be text no longer than 5,000 characters.")
    incidents = load_incident_states(path)
    incident = {
        "status": status,
        "notes": notes.strip(),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    incidents[alert_id] = incident
    _write_json_object(path, incidents)
    return incident


def append_audit_event(
    session_id: str,
    action: str,
    resource: str,
    path: Path = AUDIT_LOG_PATH,
) -> None:
    if not session_id.strip() or not action.strip() or not resource.strip():
        raise ValueError("Audit session, action, and resource must be non-empty.")
    path.parent.mkdir(parents=True, exist_ok=True)
    write_header = not path.exists() or path.stat().st_size == 0
    with path.open("a", encoding="utf-8", newline="") as audit_file:
        writer = csv.DictWriter(audit_file, fieldnames=AUDIT_COLUMNS)
        if write_header:
            writer.writeheader()
        writer.writerow(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "session_id": session_id,
                "actor": "Local browser session (no authentication configured)",
                "action": action,
                "resource": resource,
            }
        )


def load_audit_events(path: Path = AUDIT_LOG_PATH) -> pd.DataFrame:
    if not path.exists():
        return pd.DataFrame(columns=AUDIT_COLUMNS)
    try:
        events = pd.read_csv(path, dtype=str)
    except pd.errors.EmptyDataError:
        return pd.DataFrame(columns=AUDIT_COLUMNS)
    missing_columns = set(AUDIT_COLUMNS).difference(events.columns)
    if missing_columns:
        raise ValueError(
            f"Audit log is missing columns: {', '.join(sorted(missing_columns))}."
        )
    return events.loc[:, AUDIT_COLUMNS].copy()
