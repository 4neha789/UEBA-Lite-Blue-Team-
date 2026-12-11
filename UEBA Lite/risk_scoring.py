"""Weighted risk scoring with distinct, explainable detection signals."""

from __future__ import annotations

from collections.abc import Mapping

RISK_WEIGHTS = {
    "unusual_login_time": 20,
    "new_location": 25,
    "new_device": 15,
    "new_ip": 15,
    "login_burst": 25,
    "excessive_failed_attempts": 15,
    "brute_force": 20,
    "password_spraying": 25,
    "impossible_travel": 35,
    "privilege_escalation": 30,
    "suspicious_session_change": 25,
    "lateral_movement": 20,
    "dormant_account_abuse": 20,
    "excessive_data_download": 20,
    "suspicious_ip_activity": 20,
    "unauthorized_resource_access": 25,
    "peer_group_deviation": 10,
}
ML_MAX_WEIGHT = 20


def risk_contributions(
    signals: Mapping[str, bool],
    is_anomaly: bool = False,
) -> dict[str, int]:
    """Return the active rule and model contributions before the 100-point cap."""
    contributions = {
        signal: weight
        for signal, weight in RISK_WEIGHTS.items()
        if signals.get(signal, False)
    }
    if is_anomaly:
        contributions["ml_anomaly"] = ML_MAX_WEIGHT
    return contributions


def explain_risk(signals: Mapping[str, bool], is_anomaly: bool = False) -> str:
    """Format the score contributors for alert and analyst review."""
    contributions = risk_contributions(signals, is_anomaly)
    if not contributions:
        return "No risk contributions"
    return "; ".join(
        f"{signal.replace('_', ' ').title()} (+{weight})"
        for signal, weight in contributions.items()
    )


def risk_level_for_score(score: int) -> str:
    """Map a 0–100 score to the configured inclusive severity bands."""
    if not 0 <= score <= 100:
        raise ValueError("Risk score must be between 0 and 100.")
    if score <= 30:
        return "Low"
    if score <= 60:
        return "Medium"
    if score <= 80:
        return "High"
    return "Critical"


def score_risk(
    signals: Mapping[str, bool],
    is_anomaly: bool = False,
) -> tuple[int, str]:
    """Return a bounded integer risk score and its corresponding severity."""
    score = sum(risk_contributions(signals, is_anomaly).values())
    score = max(0, min(100, int(round(score))))
    return score, risk_level_for_score(score)
