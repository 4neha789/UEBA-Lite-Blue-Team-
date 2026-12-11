from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from dashboard_state import (
    DEFAULT_ALERT_MINIMUM_RISK,
    load_audit_events,
    load_dashboard_settings,
    load_incident_states,
    save_dashboard_settings,
    save_incident_state,
    append_audit_event,
)


class DashboardStateTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary_directory.name)

    def tearDown(self) -> None:
        self.temporary_directory.cleanup()

    def test_dashboard_settings_default_and_persisted_value(self) -> None:
        path = self.directory / "settings.json"
        self.assertEqual(
            load_dashboard_settings(path),
            {"alert_minimum_risk": DEFAULT_ALERT_MINIMUM_RISK},
        )
        self.assertEqual(
            save_dashboard_settings({"alert_minimum_risk": 72}, path),
            {"alert_minimum_risk": 72},
        )
        self.assertEqual(load_dashboard_settings(path)["alert_minimum_risk"], 72)

    def test_invalid_dashboard_threshold_is_rejected(self) -> None:
        path = self.directory / "settings.json"
        path.write_text(json.dumps({"alert_minimum_risk": 101}), encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "0 to 100"):
            load_dashboard_settings(path)
        with self.assertRaisesRegex(ValueError, "0 to 100"):
            save_dashboard_settings({"alert_minimum_risk": -1}, path)

    def test_incident_status_and_notes_persist(self) -> None:
        path = self.directory / "incidents.json"
        save_incident_state("UEBA-123", "In progress", "Reviewed event context.", path)
        incident = load_incident_states(path)["UEBA-123"]
        self.assertEqual(incident["status"], "In progress")
        self.assertEqual(incident["notes"], "Reviewed event context.")
        self.assertTrue(incident["updated_at"])

    def test_audit_events_append_and_load(self) -> None:
        path = self.directory / "audit.csv"
        append_audit_event("session-1", "page_view", "Dashboard", path)
        append_audit_event("session-1", "report_export", "Filtered events", path)
        events = load_audit_events(path)
        self.assertEqual(len(events), 2)
        self.assertEqual(events.iloc[-1]["action"], "report_export")
        self.assertEqual(events.iloc[-1]["actor"], "Local browser session (no authentication configured)")


if __name__ == "__main__":
    unittest.main()
