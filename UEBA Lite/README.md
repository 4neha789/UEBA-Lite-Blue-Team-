# UEBA Lite – Account Compromise Detection

UEBA Lite is a local, beginner-friendly SOC demonstration that learns historical
login patterns for individual users and highlights authentication events that
may indicate account compromise. It combines transparent behavior rules with a
scikit-learn Isolation Forest and presents the results in a Streamlit dashboard.
It is for detection and investigation only; it does not block accounts.

## Problem statement

Authentication logs contain signals that are easy to miss when reviewed one
event at a time: an unusual login hour, a new location or device, a short login
burst, or a run of failed attempts. UEBA Lite establishes per-user baselines from
historical normal events, scores deviations, and prioritizes events for SOC
review.

## Features

- Reproducible synthetic authentication data for 12 users and 1,000+ events.
- Per-user historical login-hour ranges, frequent locations/devices, daily
  login volume, common source IPs/resources, average successful session
  duration, and failed-login frequency.
- Chronological training cutoff; suspicious/future events are excluded from
  baseline and Isolation Forest training.
- Isolation Forest anomaly labels and decision scores, plus explainable rules
  for new IPs, brute force/password spraying, impossible travel, privilege
  changes, suspicious session changes, lateral movement indicators, dormant
  account logins, large downloads, suspicious IP reputation, and unauthorized
  resource access when the corresponding event fields are present.
- Risk scores from 0–100 with Low, Medium, High, and Critical levels.
- Exact risk bands: Low 0–30, Medium 31–60, High 61–80, Critical 81–100.
- Risk-factor contribution strings on scored events and alerts.
- Alert-level potential classifications and indicator-level MITRE ATT&CK
  technique mappings where a signal has a defensible mapping.
- Global login-route map and downloadable route reports with prior/current
  locations, source IP, optional destination IP, distance, elapsed time, and
  speed.
- Investigation alerts at risk 60+, with suggested actions and no automated
  account blocking.
- Dark SIEM-style SOC dashboard with risk-severity cards, active alert table,
  severity distribution, alert trends, and recent authentication activity.
- Dedicated Dashboard, Users, Behavior Analytics, Anomaly Alerts, User Risk
  Analysis, Threat Intelligence, Incident Management, Reports, Audit Logs, and
  Settings workspaces, plus the existing Metrics, Alarms, Threats, Geo
  Investigation, and Logs & Events views. Dashboard Overview, Risky Users,
  Anomalies, and Watchlist remain available in the dashboard.
- Local incident triage status/notes, configurable dashboard alert threshold,
  and a local audit trail for page views and report actions.
- Searchable user, IP, alert, and event tables with filtered CSV exports.

## Technology stack

Python 3.10+, Pandas, NumPy, scikit-learn, Streamlit, Plotly, Joblib, and CSV.
No paid API or cloud service is used.

## Architecture

```text
data_generator.py ──> data/authentication_logs.csv
                              │
                    baseline.py (historical normal events)
                              ├──> models/user_baselines.json
                              │
                    detection.py
                     ├── Isolation Forest ──> models/isolation_forest.joblib
                     ├── Rules + risk score ─> data/detection_results.csv
                     └── Alerts (risk ≥ 60) ─> data/security_alerts.csv
                        Travel routes ───────> data/geo_travel_report.csv
                        Dashboard state ──────> data/dashboard_settings.json
                                               data/incident_triage.json
                                               data/audit_log.csv
                              │
                     streamlit run app.py
```

The split is temporal and calculated from the 80th percentile timestamp of
normal events. Baselines and the model use only normal rows at or before that
cutoff. The model pipeline fits its scaler and categorical encoder on those
training rows only; unseen test categories are handled safely.

## Installation

From the project directory, create and activate a virtual environment if
desired, then install dependencies:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
```

Python 3.10 or later is recommended.

## Run locally

Run these commands from the project directory, in order:

```powershell
python data_generator.py
python baseline.py
python detection.py
streamlit run app.py
```

`data_generator.py` uses seed 42 by default and can use another reproducible
seed with `python data_generator.py --seed 7`. `detection.py` loads a saved
model when its normal training rows and cutoff are unchanged; new events after
the training cutoff can be scored without retraining. Use
`python detection.py --retrain` to force a fresh fit. The dashboard can prepare
missing output files automatically from the generated CSV.

## Detection scenarios

The generator includes normal office-hour logins and injected examples for:

- A midnight login outside the user's normal hours.
- Authentication from a new location or device.
- Fifteen login attempts within one minute.
- Consecutive failed attempts.

Each detection result contains the anomaly label and score, individual rule
signals, risk score/level, a readable reason string, and point contributions.
A risk score of 60 or above creates an investigation alert.

Optional contextual detections are conservative: impossible travel requires
valid latitude/longitude plus an explicit `geo_reliable=true` value or a
`geolocation_accuracy_km` of at most 50; absent or unreliable coordinates do
not trigger travel alerts. Additional rules consume optional fields such as
`event_type`, `session_id`, `server_id`, `download_bytes`, `is_authorized`,
`ip_threat`, and `ip_reputation_score`. Missing telemetry is not treated as
evidence of an attack. Peer-group comparison is enabled only when historical
events contain both `role` and `department` for at least two users in a group.

The map never geolocates public IP addresses through a third-party service.
For bundled synthetic events only, documentation-range IPs and known sample
city labels are shown at approximate city-centre coordinates, marked as demo
estimates and excluded from impossible-travel detection. Real events need
`latitude`, `longitude`, and either `geo_reliable=true` or
`geolocation_accuracy_km` no greater than 50. Source IP comes from
`source_ip`; destination IP is read from `destination_ip`, `dest_ip`, or
`server_ip` when provided. The CSV report is written to
`data/geo_travel_report.csv` whenever detection runs. The dashboard can
reprocess the current local CSV on demand. While Geo Investigation is open,
it checks the file every 15 seconds and processes an update after two stable
checks. An upstream collector must write complete rows to that file; this is
near-real-time file polling, not a direct identity-provider/event-stream
connector.

## Current scope and limitations

This remains a local Streamlit demonstration backed by CSV files. The added
context-sensitive rules are available to callers that supply their documented
fields, but the generated sample dataset remains authentication-focused.
Only Isolation Forest is currently used for unsupervised ML; supervised
classification, multi-model evaluation, external log ingestion, authenticated
users, a database-backed incident workflow, SOAR adapters, and PDF reporting
are not implemented. Incident triage and dashboard settings are stored in
local JSON files; the audit trail records local app sessions and does not
identify a person. The configurable alert threshold affects dashboard alert
views; the detection engine's risk model and generated
`security_alerts.csv` retain their existing default behavior. Threat
Intelligence uses only fields in local events and does not query an external
reputation feed. Do not use this demo as a production control plane or treat
an anomaly as proof of compromise.

## Tests

```powershell
python -m unittest discover -s tests -v
```

Tests cover normal office-hour activity, midnight, new locations/devices,
bursts, repeated failures, alert creation, and deterministic dataset generation.

## Screenshots

No screenshots are included yet. Start the dashboard with `streamlit run app.py`
to view it locally; screenshots can be added here after capture.

## Future improvements

- Add configurable per-user burst and failed-attempt windows.
- Evaluate precision/recall against a separately curated labeled dataset.
- Add model drift monitoring and controlled baseline refreshes.
- Support structured ingestion for real authentication providers.
- Add analyst feedback and audit trails for alert dispositions.

## Safety note

The sample IP addresses are documentation ranges, and the dataset is synthetic.
Do not treat model output as proof of compromise. Validate events with the user
and your organization's incident response procedures.
