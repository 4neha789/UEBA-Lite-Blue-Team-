"""Generate investigation-only alerts from scored detection results."""

from __future__ import annotations

import hashlib

import pandas as pd

from data_utils import ALERTS_PATH, DATA_DIR

RECOMMENDED_ACTION = (
    "Validate the user's activity with them, review recent authentication and MFA "
    "events, and escalate to the SOC if compromise is confirmed. Do not automatically "
    "block the account."
)

MITRE_BY_SIGNAL = {
    "brute_force": ("T1110.001", "Password Guessing"),
    "excessive_failed_attempts": ("T1110", "Brute Force"),
    "password_spraying": ("T1110.003", "Password Spraying"),
    "impossible_travel": ("T1078", "Valid Accounts"),
    "new_ip": ("T1078", "Valid Accounts"),
    "new_location": ("T1078", "Valid Accounts"),
    "new_device": ("T1078", "Valid Accounts"),
    "dormant_account_abuse": ("T1078", "Valid Accounts"),
    "privilege_escalation": ("T1098", "Account Manipulation"),
    "suspicious_session_change": ("T1539", "Steal Web Session Cookie"),
    "lateral_movement": ("T1021", "Remote Services"),
    "excessive_data_download": ("T1213", "Data from Information Repositories"),
}
CLASSIFICATION_BY_SIGNAL = {
    "brute_force": "Brute force",
    "excessive_failed_attempts": "Brute force indicator",
    "password_spraying": "Password spraying",
    "impossible_travel": "Possible account takeover",
    "new_ip": "Possible account takeover",
    "new_location": "Possible account takeover",
    "new_device": "Possible account takeover",
    "dormant_account_abuse": "Dormant account abuse",
    "privilege_escalation": "Privilege escalation",
    "suspicious_session_change": "Session hijacking indicator",
    "lateral_movement": "Lateral movement indicator",
    "excessive_data_download": "Excessive data access",
    "suspicious_ip_activity": "Suspicious IP activity",
    "unauthorized_resource_access": "Unauthorized resource access",
}


def _active(value) -> bool:
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def generate_alerts(results: pd.DataFrame, minimum_risk: int = 60) -> pd.DataFrame:
    """Create stable alert records for events at or above the risk threshold."""
    suspicious = results.loc[results["risk_score"] >= minimum_risk].copy()
    alerts = []
    for _, row in suspicious.iterrows():
        active_signals = [
            signal for signal in CLASSIFICATION_BY_SIGNAL if signal in row.index and _active(row[signal])
        ]
        classifications = list(
            dict.fromkeys(CLASSIFICATION_BY_SIGNAL[signal] for signal in active_signals)
        )
        techniques = list(
            dict.fromkeys(
                f"{MITRE_BY_SIGNAL[signal][0]} {MITRE_BY_SIGNAL[signal][1]}"
                for signal in active_signals
                if signal in MITRE_BY_SIGNAL
            )
        )
        fingerprint = (
            f"{row['user_id']}|{row['timestamp']}|{row['source_ip']}|{row['risk_score']}"
        )
        alerts.append(
            {
                "alert_id": "UEBA-" + hashlib.sha256(fingerprint.encode()).hexdigest()[:10].upper(),
                "username": row["username"],
                "timestamp": row["timestamp"],
                "source_ip": row["source_ip"],
                "location": row["location"],
                "risk_score": int(row["risk_score"]),
                "risk_level": row["risk_level"],
                "detection_reasons": row["detection_reasons"],
                "risk_factors": row.get("risk_factors", row["detection_reasons"]),
                "potential_attack_classification": (
                    "; ".join(classifications) if classifications else "Behavioral anomaly"
                ),
                "mitre_techniques": "; ".join(techniques) if techniques else "Not mapped",
                "recommended_action": RECOMMENDED_ACTION,
            }
        )
    return pd.DataFrame(
        alerts,
        columns=[
            "alert_id",
            "username",
            "timestamp",
            "source_ip",
            "location",
            "risk_score",
            "risk_level",
            "detection_reasons",
            "risk_factors",
            "potential_attack_classification",
            "mitre_techniques",
            "recommended_action",
        ],
    )


def save_alerts(results: pd.DataFrame) -> pd.DataFrame:
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    alerts = generate_alerts(results)
    alerts.to_csv(ALERTS_PATH, index=False)
    return alerts
