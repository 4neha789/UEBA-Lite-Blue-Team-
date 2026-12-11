"""Local geolocation validation and login-route reporting."""

from __future__ import annotations

import ipaddress
from math import asin, cos, radians, sin, sqrt

import pandas as pd

from data_utils import GEO_REPORT_PATH

DEMO_CITY_COORDINATES = {
    "Amsterdam, NL": (52.3676, 4.9041),
    "Berlin, DE": (52.5200, 13.4050),
    "Chicago, US": (41.8781, -87.6298),
    "Dubai, AE": (25.2048, 55.2708),
    "Lagos, NG": (6.5244, 3.3792),
    "London, UK": (51.5072, -0.1276),
    "Madrid, ES": (40.4168, -3.7038),
    "New York, US": (40.7128, -74.0060),
    "Singapore, SG": (1.3521, 103.8198),
    "Seoul, KR": (37.5665, 126.9780),
    "Sydney, AU": (-33.8688, 151.2093),
    "Toronto, CA": (43.6532, -79.3832),
    "Vancouver, CA": (49.2827, -123.1207),
    "Karachi, PK": (24.8607, 67.0011),
}
_DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")
)

REPORT_COLUMNS = [
    "timestamp",
    "user_id",
    "username",
    "previous_location",
    "location",
    "previous_source_ip",
    "source_ip",
    "destination_ip",
    "previous_latitude",
    "previous_longitude",
    "latitude",
    "longitude",
    "distance_km",
    "elapsed_minutes",
    "speed_kmh",
    "geo_confidence",
    "impossible_travel",
    "risk_score",
    "risk_level",
    "detection_reasons",
]


def _is_true(value: object) -> bool:
    return str(value).strip().lower() in {"true", "1", "yes", "y"}


def _number(event: pd.Series, *columns: str) -> float | None:
    for column in columns:
        value = event.get(column)
        if value is not None and pd.notna(value):
            number = pd.to_numeric(value, errors="coerce")
            if pd.notna(number):
                return float(number)
    return None


def trusted_coordinates(event: pd.Series) -> tuple[float, float] | None:
    """Return coordinates only when the event explicitly marks them reliable."""
    latitude = _number(event, "latitude", "geo_latitude")
    longitude = _number(event, "longitude", "geo_longitude")
    if latitude is None or longitude is None:
        return None
    if not -90 <= latitude <= 90 or not -180 <= longitude <= 180:
        return None
    if "geo_reliable" in event.index and not _is_true(event["geo_reliable"]):
        return None
    accuracy = _number(event, "geolocation_accuracy_km")
    if accuracy is not None and (accuracy < 0 or accuracy > 50):
        return None
    if "geo_reliable" not in event.index and accuracy is None:
        return None
    return latitude, longitude


def _is_documentation_ip(value: object) -> bool:
    try:
        address = ipaddress.ip_address(str(value))
    except ValueError:
        return False
    return any(address in network for network in _DOCUMENTATION_NETWORKS)


def _display_coordinates(event: pd.Series) -> tuple[tuple[float, float] | None, str]:
    coordinates = trusted_coordinates(event)
    if coordinates is not None:
        return coordinates, "Reliable event coordinates"
    location = str(event.get("location", "")).strip()
    if _is_documentation_ip(event.get("source_ip", "")) and location in DEMO_CITY_COORDINATES:
        return DEMO_CITY_COORDINATES[location], "Approximate synthetic demo city"
    return None, "Unavailable"


def distance_km(first: tuple[float, float], second: tuple[float, float]) -> float:
    """Calculate great-circle distance between two latitude/longitude pairs."""
    lat1, lon1 = map(radians, first)
    lat2, lon2 = map(radians, second)
    lat_delta = lat2 - lat1
    lon_delta = lon2 - lon1
    haversine = (
        sin(lat_delta / 2) ** 2
        + cos(lat1) * cos(lat2) * sin(lon_delta / 2) ** 2
    )
    return 6371 * 2 * asin(sqrt(min(1.0, haversine)))


def build_travel_report(events: pd.DataFrame) -> pd.DataFrame:
    """Build a route row per event, comparing it with the last successful login."""
    required = {"timestamp", "user_id"}
    missing = required.difference(events.columns)
    if missing:
        raise ValueError(f"Travel events are missing columns: {', '.join(sorted(missing))}")
    if events.empty:
        return pd.DataFrame(columns=REPORT_COLUMNS)

    ordered = events.copy()
    ordered["_position"] = range(len(ordered))
    ordered["timestamp"] = pd.to_datetime(
        ordered["timestamp"], errors="coerce", utc=True, format="mixed"
    )
    if ordered["timestamp"].isna().any():
        raise ValueError("Travel events contain invalid or missing timestamps.")
    ordered = ordered.sort_values(
        ["timestamp", "_position"], kind="mergesort"
    ).reset_index(drop=True)

    last_success: dict[str, dict] = {}
    records = []
    for _, event in ordered.iterrows():
        user_id = str(event["user_id"])
        current_coordinates, current_confidence = _display_coordinates(event)
        previous = last_success.get(user_id)
        previous_coordinates = previous["coordinates"] if previous else None
        elapsed_minutes = None
        route_distance = None
        speed = None
        if previous is not None:
            elapsed_minutes = (
                event["timestamp"] - previous["timestamp"]
            ).total_seconds() / 60
            if previous_coordinates is not None and current_coordinates is not None:
                route_distance = distance_km(previous_coordinates, current_coordinates)
                if elapsed_minutes > 0:
                    speed = route_distance / (elapsed_minutes / 60)

        confidence = "Unavailable"
        if previous_coordinates is not None and current_coordinates is not None:
            if (
                previous["confidence"] == "Reliable event coordinates"
                and current_confidence == "Reliable event coordinates"
            ):
                confidence = "Reliable event coordinates"
            else:
                confidence = "Approximate synthetic demo city"

        destination_ip = event.get(
            "destination_ip", event.get("dest_ip", event.get("server_ip"))
        )
        records.append(
            {
                "timestamp": event["timestamp"],
                "user_id": user_id,
                "username": event.get("username", user_id),
                "previous_location": previous["location"] if previous else "",
                "location": event.get("location", ""),
                "previous_source_ip": previous["source_ip"] if previous else "",
                "source_ip": event.get("source_ip", ""),
                "destination_ip": destination_ip if pd.notna(destination_ip) else "",
                "previous_latitude": (
                    previous_coordinates[0] if previous_coordinates is not None else None
                ),
                "previous_longitude": (
                    previous_coordinates[1] if previous_coordinates is not None else None
                ),
                "latitude": current_coordinates[0] if current_coordinates is not None else None,
                "longitude": current_coordinates[1] if current_coordinates is not None else None,
                "distance_km": round(route_distance, 1) if route_distance is not None else None,
                "elapsed_minutes": (
                    round(elapsed_minutes, 1) if elapsed_minutes is not None else None
                ),
                "speed_kmh": round(speed, 1) if speed is not None else None,
                "geo_confidence": confidence,
                "impossible_travel": _is_true(event.get("impossible_travel", False)),
                "risk_score": event.get("risk_score", 0),
                "risk_level": event.get("risk_level", "Low"),
                "detection_reasons": event.get("detection_reasons", ""),
            }
        )
        if str(event.get("login_status", "")).lower() == "success":
            last_success[user_id] = {
                "timestamp": event["timestamp"],
                "location": event.get("location", ""),
                "source_ip": event.get("source_ip", ""),
                "coordinates": current_coordinates,
                "confidence": current_confidence,
            }

    return pd.DataFrame.from_records(records, columns=REPORT_COLUMNS)


def save_travel_report(events: pd.DataFrame) -> pd.DataFrame:
    report = build_travel_report(events)
    GEO_REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    report.to_csv(GEO_REPORT_PATH, index=False)
    return report
