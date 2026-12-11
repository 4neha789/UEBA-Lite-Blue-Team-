from __future__ import annotations

import unittest

import pandas as pd

from alerts import generate_alerts
from baseline import calculate_baselines
from data_generator import generate_dataset
from data_utils import training_cutoff, training_fingerprint
from detection import detect_behavior_rules
from geo import build_travel_report
from risk_scoring import explain_risk, risk_level_for_score, score_risk


class ScenarioTests(unittest.TestCase):
    def setUp(self) -> None:
        self.baselines = {
            "users": {
                "u1": {
                    "normal_hour_min": 8,
                    "normal_hour_max": 10,
                    "frequent_locations": ["New York, US"],
                    "frequent_devices": ["Laptop"],
                    "known_ips": ["198.51.100.10"],
                }
            }
        }

    def signals_for(self, records: list[dict]) -> pd.DataFrame:
        events = pd.DataFrame(records)
        return detect_behavior_rules(events, self.baselines)

    def event(self, when: str, **overrides) -> dict:
        record = {
            "timestamp": when,
            "user_id": "u1",
            "username": "alex",
            "source_ip": "198.51.100.10",
            "location": "New York, US",
            "device": "Laptop",
            "login_status": "success",
            "failed_attempts": 0,
            "session_duration": 300,
        }
        record.update(overrides)
        return record

    def test_normal_office_hours_login_is_low_risk(self) -> None:
        signal = self.signals_for([self.event("2026-01-05T09:00:00Z")]).iloc[0]
        self.assertFalse(any(signal))
        score, level = score_risk(signal)
        self.assertEqual((score, level), (0, "Low"))

    def test_midnight_login_is_flagged(self) -> None:
        signal = self.signals_for([self.event("2026-01-05T00:00:00Z")]).iloc[0]
        self.assertTrue(signal["unusual_login_time"])
        self.assertEqual(score_risk(signal)[0], 20)

    def test_new_location_is_flagged(self) -> None:
        signal = self.signals_for(
            [self.event("2026-01-05T09:00:00Z", location="Lagos, NG")]
        ).iloc[0]
        self.assertTrue(signal["new_location"])
        self.assertEqual(score_risk(signal)[0], 25)

    def test_new_device_is_flagged(self) -> None:
        signal = self.signals_for(
            [self.event("2026-01-05T09:00:00Z", device="Unknown device")]
        ).iloc[0]
        self.assertTrue(signal["new_device"])
        self.assertEqual(score_risk(signal)[0], 15)

    def test_five_logins_within_one_minute_trigger_burst(self) -> None:
        events = [
            self.event(f"2026-01-05T09:00:{second:02d}Z")
            for second in (0, 5, 10, 15, 20)
        ]
        signals = self.signals_for(events)
        self.assertTrue(signals["login_burst"].iloc[-1])
        self.assertEqual(score_risk(signals.iloc[-1])[0], 25)

    def test_five_failed_logins_trigger_failure_signal(self) -> None:
        events = [
            self.event(
                f"2026-01-05T09:{minute:02d}:00Z",
                login_status="failed",
                failed_attempts=1,
            )
            for minute in range(5)
        ]
        signals = self.signals_for(events)
        self.assertTrue(signals["excessive_failed_attempts"].iloc[-1])
        self.assertEqual(score_risk(signals.iloc[-1])[0], 35)

    def test_risk_bands_match_inclusive_specification(self) -> None:
        cases = [
            (30, "Low"),
            (31, "Medium"),
            (60, "Medium"),
            (61, "High"),
            (80, "High"),
            (81, "Critical"),
        ]
        for expected_score, expected_level in cases:
            self.assertEqual(risk_level_for_score(expected_score), expected_level)

    def test_new_ip_and_unreliable_geolocation_handling(self) -> None:
        event = self.event(
            "2026-01-05T09:00:00Z",
            source_ip="203.0.113.99",
            latitude=40.7128,
            longitude=-74.0060,
        )
        signals = self.signals_for([event]).iloc[0]
        self.assertTrue(signals["new_ip"])
        self.assertFalse(signals["impossible_travel"])

    def test_impossible_travel_requires_reliable_coordinates(self) -> None:
        events = [
            self.event(
                "2026-01-05T09:00:00Z",
                latitude=40.7128,
                longitude=-74.0060,
                geo_reliable=True,
            ),
            self.event(
                "2026-01-05T10:00:00Z",
                latitude=51.5072,
                longitude=-0.1276,
                geo_reliable=True,
            ),
        ]
        signals = self.signals_for(events)
        self.assertTrue(signals["impossible_travel"].iloc[-1])

        events[-1]["geo_reliable"] = False
        signals = self.signals_for(events)
        self.assertFalse(signals["impossible_travel"].iloc[-1])

    def test_travel_report_includes_route_ips_and_measured_speed(self) -> None:
        events = pd.DataFrame(
            [
                self.event(
                    "2026-11-13T10:00:00+05:00",
                    location="Karachi, PK",
                    latitude=24.8607,
                    longitude=67.0011,
                    geo_reliable=True,
                ),
                self.event(
                    "2026-11-13T10:15:00+05:00",
                    location="London, UK",
                    source_ip="203.0.113.20",
                    destination_ip="10.0.0.8",
                    latitude=51.5072,
                    longitude=-0.1276,
                    geo_reliable=True,
                    impossible_travel=True,
                    login_status="failed",
                ),
            ]
        )
        report = build_travel_report(events)
        route = report.iloc[-1]
        self.assertEqual(route["previous_source_ip"], "198.51.100.10")
        self.assertEqual(route["source_ip"], "203.0.113.20")
        self.assertEqual(route["destination_ip"], "10.0.0.8")
        self.assertEqual(route["geo_confidence"], "Reliable event coordinates")
        self.assertEqual(route["elapsed_minutes"], 15.0)
        self.assertGreater(route["speed_kmh"], 900)
        self.assertTrue(route["impossible_travel"])

    def test_demo_cities_are_approximate_and_public_ips_are_not_geolocated(self) -> None:
        demo_events = pd.DataFrame(
            [
                self.event(
                    "2026-01-05T09:00:00Z",
                    location="Karachi, PK",
                    source_ip="198.51.100.10",
                ),
                self.event(
                    "2026-01-05T10:00:00Z",
                    location="London, UK",
                    source_ip="203.0.113.10",
                ),
            ]
        )
        demo_report = build_travel_report(demo_events)
        self.assertEqual(
            demo_report.iloc[-1]["geo_confidence"],
            "Approximate synthetic demo city",
        )
        self.assertFalse(demo_report["impossible_travel"].any())

        real_ip_event = pd.DataFrame(
            [
                self.event(
                    "2026-01-05T09:00:00Z",
                    source_ip="8.8.8.8",
                    location="Mountain View, US",
                )
            ]
        )
        real_ip_report = build_travel_report(real_ip_event)
        self.assertTrue(pd.isna(real_ip_report.iloc[0]["latitude"]))
        self.assertEqual(real_ip_report.iloc[0]["geo_confidence"], "Unavailable")

    def test_new_events_after_training_cutoff_do_not_change_model_fingerprint(self) -> None:
        logs = generate_dataset()
        logs["timestamp"] = pd.to_datetime(logs["timestamp"], utc=True)
        cutoff = training_cutoff(logs)
        fingerprint = training_fingerprint(logs, cutoff)
        new_event = logs.iloc[[0]].copy()
        new_event["timestamp"] = cutoff + pd.Timedelta(minutes=1)
        new_event["is_suspicious"] = False
        extended_logs = pd.concat([logs, new_event], ignore_index=True)
        self.assertEqual(training_fingerprint(extended_logs, cutoff), fingerprint)

    def test_contextual_security_rules_and_score_explanation(self) -> None:
        events = [
            self.event("2026-01-05T09:00:00Z", session_id="s1", server_id="srv-a"),
            self.event(
                "2026-01-05T09:01:00Z",
                session_id="s1",
                source_ip="203.0.113.7",
                server_id="srv-b",
                event_type="file_download",
                bytes_downloaded=60_000_000,
                is_authorized=False,
                ip_reputation_score=95,
            ),
            self.event(
                "2026-01-05T09:02:00Z",
                server_id="srv-c",
                event_type="privilege_change",
            ),
        ]
        signals = self.signals_for(events)
        self.assertTrue(signals["suspicious_session_change"].iloc[1])
        self.assertTrue(signals["excessive_data_download"].iloc[1])
        self.assertTrue(signals["unauthorized_resource_access"].iloc[1])
        self.assertTrue(signals["suspicious_ip_activity"].iloc[1])
        self.assertTrue(signals["privilege_escalation"].iloc[2])
        self.assertTrue(signals["lateral_movement"].iloc[2])
        self.assertIn("New Location (+25)", explain_risk({"new_location": True}))

    def test_invalid_timestamps_are_rejected(self) -> None:
        with self.assertRaisesRegex(ValueError, "invalid or missing timestamps"):
            self.signals_for([self.event("not-a-timestamp")])

    def test_high_risk_scenario_creates_investigation_alert(self) -> None:
        score, level = score_risk(
            {"unusual_login_time": True, "new_location": True}, is_anomaly=True
        )
        self.assertGreaterEqual(score, 60)
        result = pd.DataFrame(
            [
                {
                    "user_id": "u1",
                    "username": "alex",
                    "timestamp": "2026-01-05T00:00:00+00:00",
                    "source_ip": "198.51.100.10",
                    "location": "Lagos, NG",
                    "risk_score": score,
                    "risk_level": level,
                    "detection_reasons": "unusual login time; new location; ML anomaly",
                    "new_location": True,
                    "risk_factors": "New location (+25); Ml Anomaly (+20)",
                }
            ]
        )
        alerts = generate_alerts(result)
        self.assertEqual(len(alerts), 1)
        self.assertIn("Do not automatically block", alerts.iloc[0]["recommended_action"])
        self.assertIn("Possible account takeover", alerts.iloc[0]["potential_attack_classification"])
        self.assertIn("T1078 Valid Accounts", alerts.iloc[0]["mitre_techniques"])

    def test_generator_is_reproducible_and_meets_dataset_requirements(self) -> None:
        first = generate_dataset(seed=17)
        second = generate_dataset(seed=17)
        pd.testing.assert_frame_equal(first, second)
        self.assertGreaterEqual(len(first), 1000)
        self.assertGreaterEqual(first["user_id"].nunique(), 10)
        self.assertTrue(first["is_suspicious"].any())
        self.assertTrue(
            {
                "timestamp", "user_id", "username", "source_ip", "location",
                "device", "login_status", "failed_attempts", "session_duration",
            }.issubset(first.columns)
        )

    def test_baseline_uses_only_normal_events_through_training_cutoff(self) -> None:
        rows = pd.DataFrame(
            [
                self.event("2026-01-01T09:00:00Z"),
                self.event("2026-01-02T10:00:00Z"),
                self.event(
                    "2026-01-03T03:00:00Z",
                    location="Lagos, NG",
                    is_suspicious=True,
                ),
            ]
        )
        rows["timestamp"] = pd.to_datetime(rows["timestamp"], utc=True)
        baselines = calculate_baselines(rows, pd.Timestamp("2026-01-02T23:59:00Z"))
        user_baseline = baselines["u1"]
        self.assertEqual(user_baseline["training_event_count"], 2)
        self.assertEqual(user_baseline["frequent_locations"], ["New York, US"])
        self.assertAlmostEqual(user_baseline["average_daily_login_count"], 1.0)
        self.assertEqual(user_baseline["known_ips"], ["198.51.100.10"])
        self.assertAlmostEqual(user_baseline["average_session_duration"], 300.0)


if __name__ == "__main__":
    unittest.main()
