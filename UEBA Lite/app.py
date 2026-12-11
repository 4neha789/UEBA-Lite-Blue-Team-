"""Dark SOC/SIEM dashboard for UEBA Lite."""

from __future__ import annotations

import html
import json
import uuid

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

from alerts import generate_alerts
from baseline import BASELINE_SCHEMA_VERSION, build_baselines
from dashboard_state import (
    INCIDENT_STATUSES,
    append_audit_event,
    load_audit_events,
    load_dashboard_settings,
    load_incident_states,
    save_dashboard_settings,
    save_incident_state,
)
from data_generator import generate_dataset
from data_utils import (
    ALERTS_PATH,
    BASELINES_PATH,
    GEO_REPORT_PATH,
    LOGS_PATH,
    RESULTS_PATH,
    load_logs,
    training_fingerprint,
)
from detection import DETECTION_SIGNALS, run_detection
from geo import build_travel_report

st.set_page_config(
    page_title="UEBA Lite | Security Operations",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

BG = "#0b1020"
PANEL = "#121a2d"
PANEL_ALT = "#19243a"
GRID = "#293650"
TEXT = "#eef2ff"
MUTED = "#9aa7bf"
BLUE = "#7c83ff"
COLORS = {
    "Critical": "#ff5470",
    "High": "#ff9f43",
    "Medium": "#ffd166",
    "Low": "#35d0a0",
}

st.markdown(
    f"""
    <style>
    :root {{
        color-scheme: dark;
        --ueba-bg: {BG};
        --ueba-panel: {PANEL};
        --ueba-grid: {GRID};
        --ueba-text: {TEXT};
        --ueba-muted: {MUTED};
        --ueba-blue: {BLUE};
    }}
    .stApp {{
        background:
            radial-gradient(ellipse at 12% 0%, rgba(124, 131, 255, .16), transparent 34%),
            radial-gradient(ellipse at 92% 8%, rgba(53, 208, 160, .09), transparent 28%),
            linear-gradient(145deg, #0b1020 0%, #0c1323 48%, #101528 100%);
        color: {TEXT};
    }}
    [data-testid="stHeader"] {{ background: rgba(11, 16, 32, .72); }}
    [data-testid="stMain"] {{ background: transparent; }}
    [data-testid="stMainBlockContainer"] {{ padding-top: 1.7rem; max-width: 1680px; }}
    [data-testid="stSidebar"] {{
        background:
            radial-gradient(ellipse at 12% 0%, rgba(25, 88, 170, .16), transparent 34%),
            linear-gradient(180deg, #071225 0%, #081326 52%, #071021 100%);
        border-right: 1px solid rgba(66, 115, 184, .28);
        box-shadow: 8px 0 28px rgba(3, 7, 18, .18);
    }}
    [data-testid="stSidebar"] > div:first-child {{ padding-top: 1.15rem; }}
    [data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {{
        color: {MUTED};
    }}
    h1, h2, h3 {{ color: {TEXT}; letter-spacing: -.035em; }}
    h1 {{ font-size: 1.8rem !important; font-weight: 760 !important; }}
    h2 {{ font-size: 1.25rem !important; }}
    h3 {{ font-size: 1.03rem !important; }}
    [data-testid="stCaptionContainer"] {{ color: {MUTED}; }}
    [data-testid="stMetric"] {{
        background: linear-gradient(145deg, rgba(25, 36, 58, .96), rgba(18, 26, 45, .96));
        border: 1px solid rgba(124, 131, 255, .2);
        padding: 16px 18px; border-radius: 14px;
        box-shadow: 0 10px 24px rgba(3, 7, 18, .15);
        transition: border-color .2s ease, transform .2s ease;
    }}
    [data-testid="stMetric"]:hover {{
        border-color: rgba(124, 131, 255, .5);
        transform: translateY(-2px);
    }}
    [data-testid="stMetricLabel"] p {{ color: #b9c5dc !important; font-size: .82rem; }}
    [data-testid="stMetricValue"] {{ color: #f7f8ff !important; font-weight: 730; }}
    [data-testid="stMetricDelta"] {{ font-size: .76rem; }}
    [data-testid="stDataFrame"] {{
        border: 1px solid rgba(124, 131, 255, .18);
        border-radius: 12px; overflow: hidden;
        box-shadow: 0 10px 26px rgba(3, 7, 18, .12);
    }}
    [data-testid="stPlotlyChart"] {{
        border: 1px solid rgba(124, 131, 255, .14);
        border-radius: 12px;
        background: rgba(18, 26, 45, .38);
        padding: 4px;
    }}
    div[data-testid="stTabs"] button {{ color: #aab7cf; }}
    div[data-testid="stTabs"] button[aria-selected="true"] {{
        color: #c3c5ff; border-bottom-color: {BLUE};
    }}
    [data-testid="stRadioGroup"][aria-label="UEBA section"] {{
        gap: 8px; border-bottom: 1px solid rgba(124, 131, 255, .18);
        margin: 3px 0 20px; padding-bottom: 8px;
    }}
    [data-testid="stRadioGroup"][aria-label="UEBA section"] [data-testid="stRadioOption"] {{
        border-radius: 9px !important; padding: 8px 13px !important;
        color: #aab7cf; border: 1px solid transparent;
        transition: background .2s ease, color .2s ease;
    }}
    [data-testid="stRadioGroup"][aria-label="UEBA section"] [data-testid="stRadioOption"][data-selected="true"] {{
        color: #e7e8ff; border-color: rgba(124, 131, 255, .35);
        background: linear-gradient(100deg, rgba(124, 131, 255, .2), rgba(124, 131, 255, .07));
    }}
    [data-testid="stRadioGroup"][aria-label="UEBA section"] [data-testid="stRadioOption"] > div > div:first-child {{
        display: none !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadio"] > label {{
        display: none;
    }}
    [data-testid="stSidebar"] [data-testid="stRadioGroup"] {{
        gap: 5px;
        margin-top: 8px;
    }}
    [data-testid="stSidebar"] [data-testid="stRadioOption"] {{
        box-sizing: border-box;
        width: 100%;
        border: 1px solid transparent;
        border-radius: 10px !important;
        padding: 10px 12px !important;
        color: #aab7cf;
        transition: background .18s ease, color .18s ease, border-color .18s ease;
    }}
    [data-testid="stSidebar"] [data-testid="stRadioOption"] > div > div:first-child {{
        display: none !important;
    }}
    [data-testid="stSidebar"] [data-testid="stRadioOption"]:hover {{
        background: rgba(124, 131, 255, .09);
        color: #f0efff;
    }}
    [data-testid="stSidebar"] [data-testid="stRadioOption"][data-selected="true"] {{
        color: #f1f0ff;
        border-color: rgba(139, 117, 255, .38);
        background: linear-gradient(100deg, rgba(124, 131, 255, .22), rgba(79, 157, 255, .08));
        box-shadow: inset 3px 0 0 #8b75ff;
    }}
    .sidebar-section {{
        color: #7186a8;
        font-size: .62rem;
        font-weight: 700;
        letter-spacing: .12em;
        margin: 16px 0 6px 5px;
    }}
    .sidebar-divider {{
        height: 1px;
        background: linear-gradient(90deg, rgba(79, 157, 255, .55), rgba(139, 117, 255, .24), rgba(53, 208, 160, .06));
        margin: 18px 0 15px;
    }}
    .data-source-card {{
        border: 1px solid rgba(56, 117, 195, .25);
        border-radius: 10px;
        background: linear-gradient(145deg, rgba(16, 34, 64, .94), rgba(10, 23, 44, .96));
        padding: 11px;
        margin-top: 15px;
        color: #9aacc8;
        font-size: .69rem;
        line-height: 1.6;
    }}
    .data-source-heading {{
        color: #d8e6ff;
        font-size: .74rem;
        font-weight: 700;
        margin-bottom: 2px;
    }}
    .data-source-dot {{
        display: inline-block;
        width: 7px;
        height: 7px;
        border-radius: 50%;
        background: #35d0a0;
        box-shadow: 0 0 8px rgba(53, 208, 160, .65);
        margin-right: 7px;
    }}
    .brand {{
        padding: 2px 6px 18px;
        border-bottom: 1px solid transparent;
        border-image: linear-gradient(90deg, rgba(54, 145, 255, .48), rgba(74, 113, 177, .18)) 1;
        margin-bottom: 16px;
    }}
    .brand-name {{
        color: #f1f6ff; font-weight: 760; font-size: 1.2rem;
        display: flex; align-items: center; gap: 8px;
    }}
    .brand-mark {{
        display: inline-grid; place-items: center; width: 30px; height: 30px;
        border-radius: 10px; color: white; font-size: 1rem;
        background: linear-gradient(135deg, #168bff, #12b5d8);
        box-shadow: 0 5px 16px rgba(20, 139, 255, .28);
    }}
    .brand-sub {{ color: #91a5c5; font-size: .64rem; margin: 6px 0 0 38px; letter-spacing: .07em; }}
    .topline {{
        display:flex; justify-content:space-between; align-items:center;
        gap: 20px; border: 1px solid rgba(124, 131, 255, .24);
        border-radius: 16px; padding: 17px 20px; margin-bottom: 20px;
        background:
            radial-gradient(ellipse at 95% 0%, rgba(53, 208, 160, .12), transparent 34%),
            linear-gradient(110deg, rgba(35, 44, 77, .92), rgba(20, 29, 49, .92));
        box-shadow: 0 14px 34px rgba(3, 7, 18, .2);
    }}
    .dashboard-topline {{
        border-color: rgba(44, 129, 235, .3);
        background:
            radial-gradient(ellipse at 91% 10%, rgba(19, 132, 255, .17), transparent 34%),
            linear-gradient(110deg, rgba(10, 25, 49, .96), rgba(11, 21, 40, .96));
    }}
    .topline-kicker {{
        color: #a7a5ff; text-transform: uppercase; letter-spacing: .15em;
        font-size: .66rem; font-weight: 750; margin-bottom: 5px;
    }}
    .topline-title {{ font-size: 1.1rem; font-weight: 720; color: #f1f3ff; }}
    .topline-description {{ color: #aab7cf; font-size: .76rem; margin-top: 5px; }}
    .topline-meta {{ color:#aab7cf; font-size:.75rem; text-align:right; }}
    .live-chip {{
        display: inline-flex; align-items: center; gap: 7px;
        color: #b6f5dc; background: rgba(53, 208, 160, .1);
        border: 1px solid rgba(53, 208, 160, .25);
        border-radius: 20px; padding: 5px 10px; margin-bottom: 7px;
        font-size: .67rem; font-weight: 700; letter-spacing: .06em;
    }}
    .live-chip::before {{
        content: ""; width: 7px; height: 7px; border-radius: 50%;
        background: #35d0a0; box-shadow: 0 0 10px rgba(53, 208, 160, .8);
    }}
    .section-label {{
        color: #a6b1cb; text-transform: uppercase; letter-spacing: .13em;
        font-size: .68rem; font-weight: 750; margin: 3px 0 12px;
    }}
    .overview-kpi {{
        position: relative; display: flex; align-items: center; gap: 12px;
        overflow: hidden; min-height: 100px; padding: 14px;
        border: 1px solid rgba(74, 120, 186, .24); border-top: 2px solid var(--tone);
        border-radius: 12px;
        background: linear-gradient(145deg, rgba(20, 37, 67, .97), rgba(12, 24, 45, .97));
        box-shadow: 0 9px 24px rgba(3, 7, 18, .2);
    }}
    .overview-kpi::after {{
        content: ""; position: absolute; width: 96px; height: 96px; top: -50px; right: -24px;
        border-radius: 50%; background: var(--tone); opacity: .14; filter: blur(2px);
    }}
    .overview-icon {{
        display: grid; place-items: center; flex: 0 0 48px; height: 48px;
        border-radius: 14px; color: var(--tone); font-size: 1.35rem;
        background: rgba(255, 255, 255, .07);
        box-shadow: 0 0 20px rgba(20, 139, 255, .08);
    }}
    .overview-kpi-label {{ color: #b7c5df; font-size: .76rem; position: relative; }}
    .overview-kpi-value {{ color: #f5f8ff; font-size: 1.55rem; font-weight: 780; line-height: 1.3; position: relative; }}
    .overview-kpi-note {{ color: #8fa3c3; font-size: .68rem; position: relative; }}
    [data-testid="stVerticalBlockBorderWrapper"] {{
        border-color: rgba(55, 102, 166, .3) !important;
        border-radius: 12px !important;
        background: linear-gradient(145deg, rgba(15, 29, 53, .88), rgba(10, 21, 40, .9));
    }}
    .risk-card {{
        position: relative; overflow: hidden;
        background: linear-gradient(145deg, rgba(25, 36, 58, .98), rgba(18, 26, 45, .96));
        border:1px solid rgba(124, 131, 255, .17);
        border-radius:13px; padding:15px 17px 14px; min-height:104px;
        box-shadow: 0 10px 25px rgba(3, 7, 18, .18);
        transition: transform .2s ease, border-color .2s ease;
    }}
    .risk-card::after {{
        content: ""; position: absolute; top: -34px; right: -24px;
        width: 100px; height: 100px; border-radius: 50%;
        background: var(--tone); opacity: .11; filter: blur(2px);
    }}
    .risk-card:hover {{ transform: translateY(-3px); border-color: rgba(155, 164, 255, .56); }}
    .risk-card::before {{
        content: ""; position:absolute; inset:0 auto 0 0; width:3px;
        background:var(--tone); box-shadow:0 0 18px var(--tone);
    }}
    .risk-card-label {{ color:#c4cce0; font-size:.8rem; position:relative; }}
    .risk-card-value {{ color:#fff; font-size:1.85rem; font-weight:780; line-height:1.35; position:relative; }}
    .risk-card-foot {{ color:#929fba; font-size:.7rem; position:relative; }}
    .panel {{
        background:linear-gradient(145deg, rgba(21, 31, 52, .88), rgba(16, 24, 42, .88));
        border:1px solid rgba(124, 131, 255, .17); border-radius:13px;
        padding:16px 18px; height:100%;
    }}
    .panel-heading {{ color:#edf0ff; font-size:.94rem; font-weight:700; }}
    .panel-caption {{ color:#929fba; font-size:.73rem; margin-top:4px; }}
    .status-dot {{
        display:inline-block; width:8px; height:8px; border-radius:50%;
        margin-right:7px; background:var(--tone); box-shadow:0 0 10px var(--tone);
    }}
    .muted-note {{ color:{MUTED}; font-size:.75rem; line-height:1.7; }}
    [data-testid="stButton"] > button, [data-testid="stDownloadButton"] > button {{
        border: 1px solid rgba(150, 151, 255, .38);
        border-radius: 9px; color: #f5f4ff;
        background: linear-gradient(110deg, rgba(124, 131, 255, .24), rgba(79, 157, 255, .14));
        transition: transform .18s ease, border-color .18s ease, background .18s ease;
    }}
    [data-testid="stButton"] > button:hover, [data-testid="stDownloadButton"] > button:hover {{
        border-color: rgba(165, 166, 255, .78);
        background: linear-gradient(110deg, rgba(124, 131, 255, .36), rgba(79, 157, 255, .24));
        transform: translateY(-1px);
    }}
    [data-testid="stSidebar"] [data-testid="stExpander"] {{
        border: 1px solid transparent;
        border-radius: 8px;
        background: transparent;
        margin: 2px 0;
        transition: border-color .18s ease, background .18s ease;
    }}
    [data-testid="stSidebar"] [data-testid="stExpander"] summary {{
        color: #8296b5;
        font-size: .65rem;
        font-weight: 700;
        letter-spacing: .1em;
    }}
    [data-testid="stSidebar"] [data-testid="stExpander"]:hover {{
        border-color: rgba(59, 130, 222, .18);
        background: rgba(22, 57, 101, .16);
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] > button[data-testid="stBaseButton-tertiary"] {{
        justify-content: flex-start;
        text-align: left;
        color: #bbc9df;
        background: transparent !important;
        border-color: transparent;
        box-shadow: none;
        border-radius: 7px;
        padding: .58rem .7rem;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] > button[data-testid="stBaseButton-tertiary"]:hover {{
        color: #ffffff;
        border-color: rgba(62, 137, 232, .2);
        background: rgba(33, 82, 147, .3) !important;
    }}
    [data-testid="stSidebar"] [data-testid="stButton"] > button[data-testid="stBaseButton-primary"] {{
        justify-content: flex-start;
        text-align: left;
        color: #ffffff;
        border-color: rgba(64, 141, 242, .38);
        background: linear-gradient(100deg, #1454a6, #12396f);
        box-shadow: inset 3px 0 0 #2da8ff, 0 4px 16px rgba(17, 81, 169, .2);
        border-radius: 7px;
        padding: .58rem .7rem;
    }}
    [data-testid="stSidebar"] [data-testid="stSelectbox"] [role="combobox"],
    [data-testid="stSidebar"] [data-testid="stDateInput"] input {{
        border-color: rgba(66, 115, 184, .34);
        border-radius: 7px;
        background: rgba(8, 19, 38, .82);
    }}
    [data-testid="stTextInput"] input, [data-testid="stSelectbox"] [role="combobox"],
    [data-testid="stMultiSelect"] [role="combobox"], [data-testid="stDateInput"] input {{
        border-color: rgba(124, 131, 255, .23);
        border-radius: 9px; background-color: rgba(18, 26, 45, .8);
    }}
    [data-testid="stAlert"] {{ border-radius: 11px; }}
    @media (max-width: 720px) {{
        [data-testid="stMainBlockContainer"] {{ padding: 1rem 1rem 2rem; }}
        .topline {{ align-items: flex-start; flex-direction: column; padding: 15px; }}
        .topline-meta {{ text-align: left; }}
    }}
    @media (prefers-reduced-motion: reduce) {{
        *, *::before, *::after {{ transition-duration: .01ms !important; }}
    }}
    </style>
    """,
    unsafe_allow_html=True,
)


@st.cache_data
def load_results() -> pd.DataFrame:
    results = pd.read_csv(RESULTS_PATH)
    results["timestamp"] = pd.to_datetime(results["timestamp"], utc=True, errors="coerce")
    for column in DETECTION_SIGNALS:
        if column in results:
            results[column] = results[column].astype(str).str.lower().eq("true")
    results["risk_score"] = pd.to_numeric(results["risk_score"], errors="coerce").fillna(0)
    return results.dropna(subset=["timestamp"])


@st.cache_data
def load_baseline_file() -> dict:
    return json.loads(BASELINES_PATH.read_text(encoding="utf-8"))


def ensure_pipeline() -> None:
    if not LOGS_PATH.exists():
        LOGS_PATH.parent.mkdir(parents=True, exist_ok=True)
        generate_dataset().to_csv(LOGS_PATH, index=False)
    baseline_is_current = False
    if BASELINES_PATH.exists():
        baseline_payload = json.loads(BASELINES_PATH.read_text(encoding="utf-8"))
        baseline_cutoff = pd.Timestamp(baseline_payload["training_cutoff"])
        baseline_is_current = (
            baseline_payload.get("schema_version") == BASELINE_SCHEMA_VERSION
            and baseline_payload.get("source_fingerprint")
            == training_fingerprint(load_logs(), baseline_cutoff)
        )
    if not baseline_is_current:
        build_baselines()
    required_result_columns = {"risk_factors", *DETECTION_SIGNALS}
    results_schema_is_current = RESULTS_PATH.exists() and required_result_columns.issubset(
        pd.read_csv(RESULTS_PATH, nrows=0).columns
    )
    required_alert_columns = {
        "risk_factors",
        "potential_attack_classification",
        "mitre_techniques",
    }
    alerts_schema_is_current = ALERTS_PATH.exists() and required_alert_columns.issubset(
        pd.read_csv(ALERTS_PATH, nrows=0).columns
    )
    route_report_exists = GEO_REPORT_PATH.exists()
    input_is_newer = (
        RESULTS_PATH.exists()
        and LOGS_PATH.stat().st_mtime > RESULTS_PATH.stat().st_mtime
    )
    if (
        not baseline_is_current
        or not results_schema_is_current
        or not alerts_schema_is_current
        or not route_report_exists
        or input_is_newer
    ):
        run_detection()


def risk_counts(events: pd.DataFrame) -> dict[str, int]:
    return {
        "Critical": int((events["risk_level"] == "Critical").sum()),
        "High": int((events["risk_level"] == "High").sum()),
        "Medium": int((events["risk_level"] == "Medium").sum()),
        "Low": int((events["risk_level"] == "Low").sum()),
    }


def record_audit_action(action: str, resource: str) -> None:
    try:
        append_audit_event(
            st.session_state["ueba_session_id"],
            action,
            resource,
        )
    except OSError as exc:
        st.warning(f"Could not record this action in the local audit log: {exc}")


def risk_card(label: str, value: int, color: str, note: str) -> None:
    st.markdown(
        f"""
        <div class="risk-card" style="--tone:{color}">
          <div class="risk-card-label"><span class="status-dot"></span>{label}</div>
          <div class="risk-card-value">{value:,}</div>
          <div class="risk-card-foot">{note}</div>
        </div>
        """,
        unsafe_allow_html=True,
    )


def styled_chart(fig: go.Figure, height: int = 260) -> go.Figure:
    fig.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#aeb8c9", "size": 11},
        margin={"l": 8, "r": 8, "t": 28, "b": 8},
        height=height,
        legend={"orientation": "h", "y": 1.12, "x": 0},
    )
    fig.update_xaxes(showgrid=False, linecolor=GRID, zeroline=False)
    fig.update_yaxes(gridcolor="#273144", zeroline=False)
    return fig


def event_table(events: pd.DataFrame, max_rows: int = 8) -> pd.DataFrame:
    columns = [
        "timestamp",
        "username",
        "source_ip",
        "location",
        "risk_score",
        "risk_level",
        "detection_reasons",
    ]
    if "risk_factors" in events.columns:
        columns.append("risk_factors")
    table = events[columns].head(max_rows).copy()
    table["timestamp"] = table["timestamp"].dt.strftime("%b %d, %H:%M")
    return table.rename(
        columns={
            "timestamp": "Time",
            "username": "User",
            "source_ip": "Source IP",
            "location": "Location",
            "risk_score": "Risk",
            "risk_level": "Severity",
            "detection_reasons": "Detection reason",
            "risk_factors": "Score explanation",
        }
    )


def travel_map(routes: pd.DataFrame) -> go.Figure:
    """Render the latest observed login route for each user."""
    latest = (
        routes.dropna(subset=["latitude", "longitude"])
        .sort_values("timestamp")
        .groupby("user_id", as_index=False)
        .tail(1)
    )
    figure = go.Figure()
    for row in latest.itertuples(index=False):
        if pd.notna(row.previous_latitude) and pd.notna(row.previous_longitude):
            route_color = COLORS.get(row.risk_level, BLUE)
            approximate = row.geo_confidence != "Reliable event coordinates"
            figure.add_trace(
                go.Scattergeo(
                    lat=[row.previous_latitude, row.latitude],
                    lon=[row.previous_longitude, row.longitude],
                    mode="lines",
                    line={
                        "color": route_color,
                        "width": 2.5,
                        "dash": "dot" if approximate else "solid",
                    },
                    hoverinfo="skip",
                    showlegend=False,
                )
            )
    for severity, color in COLORS.items():
        points = latest.loc[latest["risk_level"] == severity]
        if points.empty:
            continue
        hover = [
            (
                f"<b>{html.escape(str(row.username))}</b><br>"
                f"Location: {html.escape(str(row.location))}<br>"
                f"Time: {row.timestamp}<br>"
                f"Source IP: {html.escape(str(row.source_ip))}<br>"
                f"Destination IP: {html.escape(str(row.destination_ip) if pd.notna(row.destination_ip) else 'Not provided')}<br>"
                f"Risk: {row.risk_score} ({html.escape(str(row.risk_level))})<br>"
                f"Map: {html.escape(str(row.geo_confidence))}"
            )
            for row in points.itertuples(index=False)
        ]
        figure.add_trace(
            go.Scattergeo(
                lat=points["latitude"],
                lon=points["longitude"],
                text=hover,
                hovertemplate="%{text}<extra></extra>",
                mode="markers",
                name=severity,
                marker={
                    "size": 11,
                    "color": color,
                    "line": {"width": 1, "color": "#e7ebf3"},
                    "opacity": 0.9,
                },
            )
        )
    figure.update_layout(
        template="plotly_dark",
        paper_bgcolor="rgba(0,0,0,0)",
        plot_bgcolor="rgba(0,0,0,0)",
        font={"color": "#aeb8c9", "size": 11},
        margin={"l": 0, "r": 0, "t": 12, "b": 0},
        height=590,
        geo={
            "scope": "world",
            "projection": {"type": "natural earth"},
            "showland": True,
            "landcolor": "#182337",
            "showocean": True,
            "oceancolor": "#0b1422",
            "showlakes": True,
            "lakecolor": "#0b1422",
            "showcountries": True,
            "countrycolor": "#34445a",
            "showcoastlines": True,
            "coastlinecolor": "#34445a",
            "bgcolor": "rgba(0,0,0,0)",
        },
        legend={"orientation": "h", "y": 1.02, "x": 0},
        uirevision="geo-investigation",
    )
    return figure


def _local_csv_state() -> tuple[int, int]:
    stat = LOGS_PATH.stat()
    return stat.st_mtime_ns, stat.st_size


@st.fragment(run_every="15s")
def watch_local_auth_csv() -> None:
    """Reprocess a stable local CSV update while the Geo page is open."""
    current_state = _local_csv_state()
    processed_state = st.session_state.get("ueba_geo_csv_state")
    pending_state = st.session_state.get("ueba_geo_csv_pending")
    if processed_state is None:
        st.session_state["ueba_geo_csv_state"] = current_state
        st.caption("Auto-checking the local CSV every 15 seconds while this page is open.")
    elif current_state != processed_state and current_state == pending_state:
        run_detection()
        load_results.clear()
        load_baseline_file.clear()
        st.session_state["ueba_geo_csv_state"] = current_state
        st.session_state.pop("ueba_geo_csv_pending", None)
        st.rerun(scope="app")
    elif current_state != processed_state:
        st.session_state["ueba_geo_csv_pending"] = current_state
        st.caption("CSV change detected; waiting for a stable write before reprocessing.")
    else:
        st.caption("Auto-checking the local CSV every 15 seconds while this page is open.")


try:
    ensure_pipeline()
    results = load_results()
    travel_report = build_travel_report(results)
    baseline_data = load_baseline_file().get("users", {})
except (FileNotFoundError, ValueError, OSError, RuntimeError) as exc:
    st.error(f"Could not prepare dashboard data: {exc}")
    st.info("Run `python data_generator.py`, `python baseline.py`, then `python detection.py`.")
    st.stop()

try:
    dashboard_settings = load_dashboard_settings()
    incident_states = load_incident_states()
except (OSError, ValueError) as exc:
    st.error(f"Could not load local dashboard settings or incident state: {exc}")
    st.stop()

if "ueba_session_id" not in st.session_state:
    st.session_state["ueba_session_id"] = uuid.uuid4().hex
if "ueba_active_page" not in st.session_state:
    st.session_state["ueba_active_page"] = "Dashboard"

NAV_GROUPS = {
    "MONITOR": [
        "Dashboard",
        "Users",
        "Behavior Analytics",
        "Metrics",
        "Logs & Events",
    ],
    "INVESTIGATE": [
        "Anomaly Alerts",
        "Alarms",
        "User Risk Analysis",
        "Threats",
        "Threat Intelligence",
        "Incident Management",
        "Geo Investigation",
    ],
    "OPERATIONS": [
        "Reports",
        "Audit Logs",
        "Settings",
    ],
}
PAGE_ICONS = {
    "Dashboard": "▦",
    "Users": "♙",
    "Behavior Analytics": "◌",
    "Metrics": "⌁",
    "Logs & Events": "▤",
    "Anomaly Alerts": "⚑",
    "Alarms": "♧",
    "User Risk Analysis": "♢",
    "Threats": "♢",
    "Threat Intelligence": "◎",
    "Incident Management": "◉",
    "Geo Investigation": "⌖",
    "Reports": "▧",
    "Audit Logs": "≡",
    "Settings": "⚙",
}
AVAILABLE_PAGES = {page for pages in NAV_GROUPS.values() for page in pages}
if st.session_state["ueba_active_page"] not in AVAILABLE_PAGES:
    st.session_state["ueba_active_page"] = "Dashboard"
side_page = st.session_state["ueba_active_page"]
alert_minimum_risk = dashboard_settings["alert_minimum_risk"]

with st.sidebar:
    st.markdown(
        """
        <div class="brand">
          <div class="brand-name"><span class="brand-mark">◈</span> UEBA Lite</div>
          <div class="brand-sub">SECURITY OPERATIONS CENTER</div>
        </div>
        """,
        unsafe_allow_html=True,
    )
    st.markdown('<div class="sidebar-section">WORKSPACE</div>', unsafe_allow_html=True)
    for group, pages in NAV_GROUPS.items():
        with st.expander(group, expanded=side_page in pages):
            for page in pages:
                button_type = "primary" if side_page == page else "tertiary"
                if st.button(
                    f"{PAGE_ICONS[page]}  {page}",
                    key=f"navigate_{page.lower().replace(' ', '_')}",
                    type=button_type,
                    width="stretch",
                ):
                    st.session_state["ueba_active_page"] = page
                    st.rerun()
    st.markdown('<div class="sidebar-divider"></div>', unsafe_allow_html=True)
    st.markdown('<div class="sidebar-section">EVENT FILTERS</div>', unsafe_allow_html=True)
    user_options = ["All users"] + sorted(results["username"].dropna().unique().tolist())
    selected_user = st.selectbox("User", user_options)
    severity_options = ["All severities", "Critical", "High", "Medium", "Low"]
    selected_severity = st.selectbox("Severity", severity_options)
    start_date = results["timestamp"].min().date()
    end_date = results["timestamp"].max().date()
    date_range = st.date_input(
        "Event date",
        value=(start_date, end_date),
        min_value=start_date,
        max_value=end_date,
    )
    if isinstance(date_range, tuple) and len(date_range) == 2:
        date_from, date_to = date_range
    else:
        date_from = date_to = date_range
    if st.button("↻  Re-run detection", width="stretch"):
        append_audit_event(
            st.session_state["ueba_session_id"],
            "detection_rerun",
            "Authentication dataset",
        )
        run_detection(retrain=True)
        load_results.clear()
        load_baseline_file.clear()
        st.session_state["ueba_geo_csv_state"] = _local_csv_state()
        st.session_state.pop("ueba_geo_csv_pending", None)
        st.rerun()
    st.markdown(
        """
        <div class="data-source-card">
          <div class="data-source-heading"><span class="data-source-dot"></span>Local data source</div>
          CSV snapshot · refresh to reprocess
        </div>
        """,
        unsafe_allow_html=True,
    )

filtered = results.loc[results["timestamp"].dt.date.between(date_from, date_to)].copy()
if selected_user != "All users":
    filtered = filtered.loc[filtered["username"] == selected_user]
if selected_severity != "All severities":
    filtered = filtered.loc[filtered["risk_level"] == selected_severity]
filtered = filtered.sort_values("timestamp", ascending=False)
filtered_alerts = generate_alerts(filtered, minimum_risk=alert_minimum_risk)
counts = risk_counts(filtered)

if side_page == "Dashboard":
    top_section = st.radio(
        "UEBA section",
        ["Overview", "Risky Users", "Anomalies", "Watchlist"],
        horizontal=True,
        label_visibility="collapsed",
    )
else:
    top_section = None

page_headers = {
    ("Dashboard", "Overview"): (
        "UEBA Dashboard",
        "Detect. Analyze. Respond.",
    ),
    ("Dashboard", "Risky Users"): (
        "Risky users",
        "Review accounts ranked by observed risk and alert activity.",
    ),
    ("Dashboard", "Anomalies"): (
        "Anomaly investigation",
        "Search and review events prioritized for analyst investigation.",
    ),
    ("Dashboard", "Watchlist"): (
        "User watchlist",
        "Keep selected accounts and their latest activity in focus.",
    ),
    ("Users", None): (
        "Users",
        "Browse observed accounts, baseline context, and recent authentication activity.",
    ),
    ("Behavior Analytics", None): (
        "Behavior analytics",
        "Compare observed activity with the normal patterns learned for each account.",
    ),
    ("Anomaly Alerts", None): (
        "Anomaly alerts",
        "Investigate high-risk events and model-identified behavioral outliers.",
    ),
    ("User Risk Analysis", None): (
        "User risk analysis",
        "Profile account risk using event history, rule signals, and anomaly scores.",
    ),
    ("Threat Intelligence", None): (
        "Threat intelligence",
        "Review IP evidence present in local authentication events; no external feed is connected.",
    ),
    ("Incident Management", None): (
        "Incident management",
        "Track investigation status and analyst notes for generated UEBA alerts.",
    ),
    ("Reports", None): (
        "Reports",
        "Build and download filtered event, alert, and route reports.",
    ),
    ("Audit Logs", None): (
        "Audit logs",
        "Review page views and analyst actions recorded by this local app session.",
    ),
    ("Settings", None): (
        "Settings",
        "Configure the local alert threshold without changing model weights or event scores.",
    ),
    ("Metrics", None): (
        "Analytics & trends",
        "Explore risk scores and behavioral signals across the selected period.",
    ),
    ("Logs & Events", None): (
        "Authentication events",
        "Filter, inspect, and export the underlying authentication records.",
    ),
    ("Threats", None): (
        "Risky users",
        "Review accounts ranked by observed risk and alert activity.",
    ),
    ("Alarms", None): (
        "Anomalies & alerts",
        "Search and review events prioritized for analyst investigation.",
    ),
    ("Geo Investigation", None): (
        "Geographic investigation",
        "Inspect observed login routes and location-based risk signals.",
    ),
}
page_title, page_description = page_headers.get(
    (side_page, top_section if side_page == "Dashboard" else None),
    ("Security operations", "User and entity behavior analytics."),
)
report_generated_at = pd.Timestamp.now(tz="UTC").strftime("%Y-%m-%d %H:%M:%S")
topline_class = (
    "topline dashboard-topline"
    if side_page == "Dashboard" and top_section == "Overview"
    else "topline"
)
st.markdown(
    f"""
    <div class="{topline_class}">
      <div>
        <div class="topline-kicker">UEBA Lite &nbsp; / &nbsp; Security operations</div>
        <div class="topline-title">{page_title}</div>
        <div class="topline-description">{page_description}</div>
      </div>
      <div class="topline-meta">
        <div class="live-chip">LOCAL SNAPSHOT</div><br>
        Updated {report_generated_at} UTC
      </div>
    </div>
    """,
    unsafe_allow_html=True,
)
if st.session_state.get("ueba_last_view") != page_title:
    try:
        append_audit_event(
            st.session_state["ueba_session_id"],
            "page_view",
            page_title,
        )
    except OSError as exc:
        st.warning(f"Could not record this page view in the local audit log: {exc}")
    st.session_state["ueba_last_view"] = page_title

if side_page == "Metrics" or (
    side_page == "Dashboard" and top_section != "Overview"
):
    st.markdown('<div class="section-label">Current risk overview</div>', unsafe_allow_html=True)
    metric_cols = st.columns(4, gap="small")
    metrics = [
        ("Critical risk", counts["Critical"], COLORS["Critical"], "Risk score 81–100"),
        ("High risk", counts["High"], COLORS["High"], "Risk score 61–80"),
        ("Medium risk", counts["Medium"], COLORS["Medium"], "Risk score 31–60"),
        ("Low risk", counts["Low"], COLORS["Low"], "Risk score 0–30"),
    ]
    for column, metric in zip(metric_cols, metrics):
        with column:
            risk_card(*metric)
    st.write("")

if side_page == "Dashboard" and top_section == "Overview":
    total_events = len(filtered)
    total_users = filtered["user_id"].nunique()
    suspicious_count = int((filtered["anomaly_label"] == -1).sum())
    dashboard_kpis = [
        ("♙", "Total Users", f"{total_users:,}", "Accounts observed", "#168bff"),
        ("⚑", "Suspicious Activities", f"{suspicious_count:,}", "ML-identified anomalies", "#19d3a2"),
        ("⚠", "Active Alerts", f"{len(filtered_alerts):,}", "Requiring investigation", "#ffae42"),
        ("▤", "Total Events", f"{total_events:,}", "Filtered authentication events", "#a855f7"),
    ]
    kpi_columns = st.columns(4, gap="small")
    for column, (icon, label, value, note, tone) in zip(kpi_columns, dashboard_kpis):
        with column:
            st.markdown(
                f"""
                <div class="overview-kpi" style="--tone:{tone}">
                  <div class="overview-icon">{icon}</div>
                  <div>
                    <div class="overview-kpi-label">{label}</div>
                    <div class="overview-kpi-value">{value}</div>
                    <div class="overview-kpi-note">{note}</div>
                  </div>
                </div>
                """,
                unsafe_allow_html=True,
            )

    st.write("")
    behavior_data = filtered[["timestamp", "anomaly_label"]].copy()
    if not behavior_data.empty:
        behavior_data["Date"] = behavior_data["timestamp"].dt.floor("D")
        behavior_data["Behavior"] = behavior_data["anomaly_label"].eq(-1).map(
            {False: "Normal Behavior", True: "Anomalies"}
        )
        behavior_daily = (
            behavior_data.groupby(["Date", "Behavior"])
            .size()
            .unstack(fill_value=0)
            .reindex(columns=["Normal Behavior", "Anomalies"], fill_value=0)
            .tail(14)
            .reset_index()
            .melt(id_vars="Date", var_name="Behavior", value_name="Events")
        )
    else:
        behavior_daily = pd.DataFrame(columns=["Date", "Behavior", "Events"])

    top_row = st.columns([1.35, 1, 1.1], gap="small")
    with top_row[0]:
        with st.container(border=True):
            st.markdown(
                '<div class="panel-heading">Behavior Overview</div><div class="panel-caption">Normal activity compared with ML anomalies</div>',
                unsafe_allow_html=True,
            )
            if behavior_daily.empty:
                st.info("No events match the current filters.")
            else:
                behavior_chart = px.line(
                    behavior_daily,
                    x="Date",
                    y="Events",
                    color="Behavior",
                    markers=True,
                    color_discrete_map={
                        "Normal Behavior": "#398bff",
                        "Anomalies": "#ff536d",
                    },
                )
                behavior_chart.update_traces(line={"width": 2.5}, marker={"size": 6})
                st.plotly_chart(
                    styled_chart(behavior_chart, 245),
                    width="stretch",
                    config={"displayModeBar": False},
                )
    with top_row[1]:
        with st.container(border=True):
            st.markdown(
                '<div class="panel-heading">Risk Distribution</div><div class="panel-caption">Events by calculated risk level</div>',
                unsafe_allow_html=True,
            )
            severity_df = pd.DataFrame(
                {"Severity": list(counts), "Events": list(counts.values())}
            )
            donut = px.pie(
                severity_df,
                names="Severity",
                values="Events",
                hole=0.64,
                color="Severity",
                color_discrete_map=COLORS,
            )
            donut.update_traces(
                textinfo="percent",
                textfont={"size": 11},
                marker={"line": {"color": PANEL, "width": 3}},
            )
            donut.update_layout(
                legend={"orientation": "v", "x": 1.0, "y": 0.5},
                margin={"l": 0, "r": 0, "t": 15, "b": 0},
            )
            st.plotly_chart(
                styled_chart(donut, 245),
                width="stretch",
                config={"displayModeBar": False},
            )
    with top_row[2]:
        with st.container(border=True):
            st.markdown(
                '<div class="panel-heading">Top Risky Users</div><div class="panel-caption">Highest observed event risk</div>',
                unsafe_allow_html=True,
            )
            if filtered.empty:
                st.info("No users match the current filters.")
            else:
                top_risky_users = (
                    filtered.sort_values(
                        ["risk_score", "timestamp"], ascending=[False, False]
                    )
                    .drop_duplicates("username")
                    .loc[:, ["username", "risk_score", "risk_level"]]
                    .head(5)
                    .rename(
                        columns={
                            "username": "User",
                            "risk_score": "Risk Score",
                            "risk_level": "Status",
                        }
                    )
                )
                top_risky_users["Risk Score"] = top_risky_users["Risk Score"].round(1)
                st.dataframe(
                    top_risky_users,
                    width="stretch",
                    hide_index=True,
                    height=245,
                )

    st.write("")
    bottom_row = st.columns([1.25, 1.1, .8], gap="small")
    with bottom_row[0]:
        with st.container(border=True):
            st.markdown(
                '<div class="panel-heading">Recent Alerts</div><div class="panel-caption">Latest filtered activity requiring review</div>',
                unsafe_allow_html=True,
            )
            if filtered_alerts.empty:
                st.success("No active alerts in the selected period.")
            else:
                alert_preview = (
                    filtered_alerts.sort_values(
                        ["timestamp", "risk_score"], ascending=[False, False]
                    )
                    .head(5)[
                        ["timestamp", "username", "detection_reasons", "risk_level"]
                    ]
                    .copy()
                )
                alert_preview["timestamp"] = alert_preview["timestamp"].dt.strftime(
                    "%d %b, %H:%M"
                )
                st.dataframe(
                    alert_preview.rename(
                        columns={
                            "timestamp": "Time",
                            "username": "User",
                            "detection_reasons": "Event",
                            "risk_level": "Risk Level",
                        }
                    ),
                    width="stretch",
                    hide_index=True,
                    height=245,
                )
    with bottom_row[1]:
        with st.container(border=True):
            st.markdown(
                '<div class="panel-heading">Device &amp; Location Insights</div><div class="panel-caption">Observed locations in the selected event range</div>',
                unsafe_allow_html=True,
            )
            map_view = travel_report.loc[
                travel_report["timestamp"].dt.date.between(date_from, date_to)
            ].copy()
            if selected_user != "All users":
                map_view = map_view.loc[map_view["username"] == selected_user]
            if selected_severity != "All severities":
                map_view = map_view.loc[map_view["risk_level"] == selected_severity]
            map_view = map_view.dropna(subset=["latitude", "longitude"])
            if map_view.empty:
                st.info("No mapped login events match the current filters.")
            else:
                location_figure = travel_map(map_view)
                location_figure.update_layout(
                    height=220,
                    showlegend=False,
                    margin={"l": 0, "r": 0, "t": 0, "b": 0},
                )
                st.plotly_chart(
                    location_figure,
                    width="stretch",
                    config={"displayModeBar": False},
                )
                locations = map_view["location"].value_counts().head(3)
                location_caption = " · ".join(
                    f"{location} ({count})" for location, count in locations.items()
                )
                if location_caption:
                    st.caption(f"Top locations · {location_caption}")
    with bottom_row[2]:
        with st.container(border=True):
            st.markdown(
                '<div class="panel-heading">Quick Actions</div><div class="panel-caption">Open a related workspace</div>',
                unsafe_allow_html=True,
            )
            quick_actions = [
                ("⌕ Investigate User Activity", "User Risk Analysis"),
                ("▤ Generate Report", "Reports"),
                ("♙ Manage Users", "Users"),
                ("⚙ Configure Alerts", "Settings"),
            ]
            for first_action in (0, 2):
                action_columns = st.columns(2, gap="small")
                for column, (label, destination) in zip(
                    action_columns, quick_actions[first_action:first_action + 2]
                ):
                    with column:
                        if st.button(
                            label,
                            key=f"dashboard_quick_{destination.lower().replace(' ', '_')}",
                            width="stretch",
                        ):
                            st.session_state["ueba_active_page"] = destination
                            st.rerun()

    with st.expander("Additional dashboard insights", expanded=False):
        insight_columns = st.columns([1, 1, 1.45], gap="small")
        with insight_columns[0]:
            st.markdown(
                '<div class="panel-heading">Top detection signals</div><div class="panel-caption">Most frequent behavioral indicators</div>',
                unsafe_allow_html=True,
            )
            signal_labels = {
                "unusual_login_time": "Unusual login time",
                "new_location": "New location",
                "new_device": "New device",
                "login_burst": "Login burst",
                "excessive_failed_attempts": "Failed attempts",
            }
            signal_counts = pd.DataFrame(
                [
                    {"Signal": label, "Events": int(filtered[column].sum())}
                    for column, label in signal_labels.items()
                    if column in filtered
                ]
            ).sort_values("Events")
            bar = px.bar(
                signal_counts,
                x="Events",
                y="Signal",
                orientation="h",
                color_discrete_sequence=[BLUE],
            )
            bar.update_layout(showlegend=False)
            st.plotly_chart(
                styled_chart(bar, 220),
                width="stretch",
                config={"displayModeBar": False},
            )
        with insight_columns[1]:
            st.markdown(
                '<div class="panel-heading">Recent incidents</div><div class="panel-caption">Users with most high-risk events</div>',
                unsafe_allow_html=True,
            )
            if filtered_alerts.empty:
                st.caption("No active incidents.")
            else:
                incident_summary = (
                    filtered_alerts.groupby("username", as_index=False)
                    .agg(Events=("alert_id", "count"), MaxRisk=("risk_score", "max"))
                    .sort_values(["Events", "MaxRisk"], ascending=False)
                    .head(5)
                )
                st.dataframe(
                    incident_summary.rename(
                        columns={
                            "username": "User",
                            "Events": "Alerts",
                            "MaxRisk": "Top risk",
                        }
                    ),
                    width="stretch",
                    hide_index=True,
                    height=220,
                )
        with insight_columns[2]:
            st.markdown(
                '<div class="panel-heading">Alerts over time</div><div class="panel-caption">High-risk detections by day</div>',
                unsafe_allow_html=True,
            )
            if filtered_alerts.empty:
                st.caption("No alert activity in this period.")
            else:
                alert_times = pd.to_datetime(
                    filtered_alerts["timestamp"], utc=True, errors="coerce"
                )
                alert_series = (
                    pd.DataFrame(
                        {
                            "timestamp": alert_times,
                            "Severity": filtered_alerts["risk_level"],
                        }
                    )
                    .dropna()
                    .assign(Date=lambda frame: frame["timestamp"].dt.floor("D"))
                    .groupby(["Date", "Severity"], as_index=False)
                    .size()
                    .rename(columns={"size": "Alerts"})
                )
                alert_trend = px.line(
                    alert_series,
                    x="Date",
                    y="Alerts",
                    color="Severity",
                    markers=True,
                    color_discrete_map=COLORS,
                )
                st.plotly_chart(
                    styled_chart(alert_trend, 220),
                    width="stretch",
                    config={"displayModeBar": False},
                )

        st.markdown(
            '<div class="panel-heading">Authentication activity timeline</div><div class="panel-caption">Recent login activity and outcomes</div>',
            unsafe_allow_html=True,
        )
        timeline = filtered[
            ["timestamp", "username", "source_ip", "login_status", "location", "risk_level"]
        ].head(8).copy()
        timeline["timestamp"] = timeline["timestamp"].dt.strftime("%b %d, %H:%M")
        st.dataframe(
            timeline.rename(
                columns={
                    "timestamp": "Event time",
                    "username": "Username",
                    "source_ip": "Source IP",
                    "login_status": "Outcome",
                    "location": "Location",
                    "risk_level": "Risk",
                }
            ),
            width="stretch",
            hide_index=True,
        )

elif side_page == "Users":
    if filtered.empty:
        st.info("No users have events matching the selected filters.")
    else:
        user_summary = (
            filtered.groupby(["user_id", "username"], as_index=False)
            .agg(
                Events=("risk_score", "size"),
                Successful=("login_status", lambda values: int((values == "success").sum())),
                Failed=("login_status", lambda values: int((values == "failed").sum())),
                MaxRisk=("risk_score", "max"),
                LatestEvent=("timestamp", "max"),
            )
            .sort_values(["MaxRisk", "Events"], ascending=False)
        )
        user_search = st.text_input("Search users", placeholder="Username or user ID")
        if user_search:
            user_summary = user_summary.loc[
                (
                    user_summary["username"].str.contains(
                        user_search, case=False, na=False, regex=False
                    )
                    | user_summary["user_id"].str.contains(
                        user_search, case=False, na=False, regex=False
                    )
                )
            ]
        st.caption(f"{len(user_summary):,} users in the selected event range")
        st.dataframe(
            user_summary.rename(
                columns={
                    "user_id": "User ID",
                    "username": "Username",
                    "Events": "Events",
                    "Successful": "Successful logins",
                    "Failed": "Failed logins",
                    "MaxRisk": "Maximum risk",
                    "LatestEvent": "Latest event",
                }
            ),
            width="stretch",
            hide_index=True,
        )
        if not user_summary.empty:
            selected_username = st.selectbox(
                "Open user profile",
                user_summary["username"].tolist(),
                key="user_directory_selection",
            )
            selected_user_row = user_summary.loc[
                user_summary["username"] == selected_username
            ].iloc[0]
            user_baseline = next(
                (
                    item
                    for item in baseline_data.values()
                    if item.get("username") == selected_username
                ),
                {},
            )
            profile_metrics = st.columns(4)
            profile_metrics[0].metric("Events", f"{selected_user_row['Events']:,}")
            profile_metrics[1].metric(
                "Maximum risk", f"{selected_user_row['MaxRisk']:.0f}/100"
            )
            profile_metrics[2].metric(
                "Usual login window",
                f"{user_baseline.get('normal_hour_min', 0):.0f}:00–"
                f"{user_baseline.get('normal_hour_max', 23):.0f}:00",
            )
            profile_metrics[3].metric(
                "Average daily logins",
                f"{user_baseline.get('average_daily_login_count', 0):.2f}",
            )
            st.markdown("#### Behavior baseline")
            baseline_columns = st.columns(3)
            baseline_columns[0].write(
                f"**Role:** {user_baseline.get('role', 'Not provided')}"
            )
            baseline_columns[1].write(
                f"**Frequent locations:** "
                f"{', '.join(user_baseline.get('frequent_locations', [])) or 'Not available'}"
            )
            baseline_columns[2].write(
                f"**Frequent devices:** "
                f"{', '.join(user_baseline.get('frequent_devices', [])) or 'Not available'}"
            )
            user_events = filtered.loc[
                filtered["username"] == selected_username
            ].sort_values("timestamp", ascending=False)
            st.markdown("#### Recent activity")
            st.dataframe(event_table(user_events, 15), width="stretch", hide_index=True)

elif side_page == "Behavior Analytics":
    if filtered.empty:
        st.info("No behavior events match the selected filters.")
    else:
        signal_rows = [
            {
                "Signal": signal.replace("_", " ").title(),
                "Events": int(filtered[signal].sum()),
            }
            for signal in DETECTION_SIGNALS
            if signal in filtered
        ]
        signal_summary = pd.DataFrame(signal_rows).sort_values("Events")
        total_deviations = int(signal_summary["Events"].sum()) if not signal_summary.empty else 0
        behavior_metrics = st.columns(3)
        behavior_metrics[0].metric("Events analyzed", f"{len(filtered):,}")
        behavior_metrics[1].metric(
            "Events with ML anomaly", f"{int((filtered['anomaly_label'] == -1).sum()):,}"
        )
        behavior_metrics[2].metric("Rule signals observed", f"{total_deviations:,}")

        chart_col, profile_col = st.columns([1.5, 1], gap="medium")
        with chart_col:
            st.markdown(
                '<div class="panel-heading">Behavioral deviations</div>'
                '<div class="panel-caption">Observed rule signals in the selected event range</div>',
                unsafe_allow_html=True,
            )
            if not signal_summary.empty:
                signal_chart = px.bar(
                    signal_summary,
                    x="Events",
                    y="Signal",
                    orientation="h",
                    color="Events",
                    color_continuous_scale=["#34446c", BLUE, "#35d0a0"],
                )
                signal_chart.update_layout(showlegend=False, coloraxis_showscale=False)
                st.plotly_chart(
                    styled_chart(signal_chart, 330),
                    width="stretch",
                    config={"displayModeBar": False},
                )
        with profile_col:
            selected_behavior_user = st.selectbox(
                "Compare user behavior",
                sorted(filtered["username"].dropna().unique().tolist()),
                key="behavior_profile_user",
            )
            behavior_baseline = next(
                (
                    item
                    for item in baseline_data.values()
                    if item.get("username") == selected_behavior_user
                ),
                {},
            )
            behavior_events = filtered.loc[
                filtered["username"] == selected_behavior_user
            ].copy()
            observed_hour = behavior_events["timestamp"].dt.hour
            average_observed_hour = (
                float(observed_hour.mean()) if not observed_hour.empty else 0.0
            )
            st.metric(
                "Baseline login window",
                f"{behavior_baseline.get('normal_hour_min', 0):.0f}:00–"
                f"{behavior_baseline.get('normal_hour_max', 23):.0f}:00",
            )
            st.metric(
                "Average observed login hour",
                f"{average_observed_hour:.1f}:00",
                help="Calculated from the currently filtered events.",
            )
            st.caption(
                f"Baseline uses {behavior_baseline.get('training_event_count', 0)} "
                "normal historical events."
            )

        st.markdown("#### Events with the highest risk")
        deviations = filtered.loc[
            (filtered["risk_score"] > 0) | (filtered["anomaly_label"] == -1)
        ].sort_values(["risk_score", "timestamp"], ascending=[False, False])
        st.dataframe(event_table(deviations, 25), width="stretch", hide_index=True)

elif top_section == "Risky Users" or side_page in {
    "Threats",
    "User Risk Analysis",
}:
    if filtered.empty:
        st.info("No events match the current filters.")
    else:
        risky = (
            filtered.groupby(["user_id", "username"], as_index=False)
            .agg(
                Events=("risk_score", "size"),
                HighRisk=("risk_score", lambda values: int((values >= 60).sum())),
                MaxRisk=("risk_score", "max"),
                AvgRisk=("risk_score", "mean"),
                FailedLogins=("login_status", lambda values: int((values == "failed").sum())),
            )
            .sort_values(["MaxRisk", "HighRisk"], ascending=False)
        )
        st.dataframe(
            risky.rename(
                columns={
                    "user_id": "User ID",
                    "username": "Username",
                    "Events": "Events",
                    "HighRisk": "High-risk events",
                    "MaxRisk": "Max risk",
                    "AvgRisk": "Average risk",
                    "FailedLogins": "Failed logins",
                }
            ),
            width="stretch",
            hide_index=True,
        )
        selected = st.selectbox("Inspect user", risky["username"].tolist())
        profile = risky.loc[risky["username"] == selected].iloc[0]
        baseline = next(
            (item for item in baseline_data.values() if item.get("username") == selected), {}
        )
        details = st.columns(4)
        details[0].metric("Highest risk", f"{profile['MaxRisk']:.0f}/100")
        details[1].metric("High-risk events", f"{profile['HighRisk']:.0f}")
        details[2].metric("Typical hours", f"{baseline.get('normal_hour_min', 0):.0f}:00–{baseline.get('normal_hour_max', 23):.0f}:00")
        details[3].metric("Avg. daily logins", f"{baseline.get('average_daily_login_count', 0):.2f}")
        user_events = filtered.loc[filtered["username"] == selected].sort_values(
            "timestamp", ascending=False
        )
        st.dataframe(event_table(user_events, 10), width="stretch", hide_index=True)

elif top_section == "Anomalies" or side_page in {"Alarms", "Anomaly Alerts"}:
    query = st.text_input("Search anomalies", placeholder="Search username, source IP, location, or reason…")
    severity_filter = st.selectbox(
        "Anomaly severity",
        ["All severities", "Critical", "High", "Medium", "Low"],
        key="anomaly_severity",
    )
    if side_page == "Anomaly Alerts":
        anomalies = filtered.loc[
            (filtered["anomaly_label"] == -1)
            | (filtered["risk_score"] >= alert_minimum_risk)
        ].copy()
    else:
        anomalies = filtered.loc[filtered["anomaly_label"] == -1].copy()
    if severity_filter != "All severities":
        anomalies = anomalies.loc[anomalies["risk_level"] == severity_filter]
    if query:
        searchable = (
            anomalies["username"].astype(str)
            + " "
            + anomalies["source_ip"].astype(str)
            + " "
            + anomalies["location"].astype(str)
            + " "
            + anomalies["detection_reasons"].astype(str)
        )
        anomalies = anomalies.loc[
            searchable.str.contains(query, case=False, na=False, regex=False)
        ]
    anomalies = anomalies.sort_values(["risk_score", "timestamp"], ascending=[False, False])
    st.caption(f"{len(anomalies):,} matching anomalies")
    st.dataframe(event_table(anomalies, 100), width="stretch", hide_index=True)
    if not anomalies.empty:
        st.markdown("#### Anomaly score distribution")
        score_plot = px.histogram(
            anomalies,
            x="anomaly_score",
            color="risk_level",
            color_discrete_map=COLORS,
            nbins=24,
        )
        st.plotly_chart(
            styled_chart(score_plot, 270), width="stretch", config={"displayModeBar": False}
        )

elif top_section == "Watchlist":
    username_list = sorted(results["username"].dropna().unique().tolist())
    watchlist = st.multiselect(
        "Watched accounts",
        username_list,
        default=st.session_state.get("ueba_watchlist", []),
    )
    st.session_state["ueba_watchlist"] = watchlist
    if watchlist:
        watched_events = filtered.loc[filtered["username"].isin(watchlist)].sort_values(
            "risk_score", ascending=False
        )
        st.dataframe(event_table(watched_events, 100), width="stretch", hide_index=True)
    else:
        st.info("Add accounts to the watchlist to monitor their login activity here.")

elif side_page == "Threat Intelligence":
    st.info(
        "This view uses only evidence in the local authentication events. "
        "No external reputation or threat-intelligence feed is configured."
    )
    if filtered.empty:
        st.info("No source IP activity matches the selected filters.")
    else:
        ip_summary = (
            filtered.groupby("source_ip", as_index=False)
            .agg(
                Events=("risk_score", "size"),
                Users=("user_id", "nunique"),
                FailedLogins=("login_status", lambda values: int((values == "failed").sum())),
                NewIPEvents=("new_ip", "sum"),
                ThreatSignals=("suspicious_ip_activity", "sum"),
                MaximumRisk=("risk_score", "max"),
            )
            .sort_values(
                ["ThreatSignals", "MaximumRisk", "Events"],
                ascending=[False, False, False],
            )
        )
        ip_summary["Evidence"] = ip_summary.apply(
            lambda row: (
                "Threat signal observed"
                if row["ThreatSignals"] > 0
                else "New to user baseline"
                if row["NewIPEvents"] > 0
                else "No threat signal in local data"
            ),
            axis=1,
        )
        ip_metrics = st.columns(3)
        ip_metrics[0].metric("Unique source IPs", f"{ip_summary['source_ip'].nunique():,}")
        ip_metrics[1].metric("Unfamiliar-IP events", f"{int(ip_summary['NewIPEvents'].sum()):,}")
        ip_metrics[2].metric("Explicit threat signals", f"{int(ip_summary['ThreatSignals'].sum()):,}")
        ip_query = st.text_input("Search source IPs", placeholder="Source IP address")
        if ip_query:
            ip_summary = ip_summary.loc[
                ip_summary["source_ip"].str.contains(
                    ip_query, case=False, na=False, regex=False
                )
            ]
        st.dataframe(
            ip_summary.rename(
                columns={
                    "source_ip": "Source IP",
                    "Events": "Events",
                    "Users": "Users",
                    "FailedLogins": "Failed logins",
                    "NewIPEvents": "New-to-baseline events",
                    "ThreatSignals": "Threat signals",
                    "MaximumRisk": "Maximum risk",
                }
            ),
            width="stretch",
            hide_index=True,
        )

elif side_page == "Incident Management":
    incident_alerts = generate_alerts(filtered, minimum_risk=alert_minimum_risk)
    if incident_alerts.empty:
        st.info(
            f"No events meet the configured alert threshold of {alert_minimum_risk} "
            "for the current filters."
        )
    else:
        incident_alerts["Status"] = incident_alerts["alert_id"].map(
            lambda alert_id: incident_states.get(alert_id, {}).get("status", "Open")
        )
        incident_alerts["Updated"] = incident_alerts["alert_id"].map(
            lambda alert_id: incident_states.get(alert_id, {}).get("updated_at", "")
        )
        status_counts = incident_alerts["Status"].value_counts()
        status_cols = st.columns(len(INCIDENT_STATUSES))
        for column, status in zip(status_cols, INCIDENT_STATUSES):
            column.metric(status, f"{int(status_counts.get(status, 0)):,}")
        st.caption(
            "Incident status and notes are stored in a local JSON file. "
            "No user authentication or shared case-management service is configured."
        )
        st.dataframe(
            incident_alerts[
                [
                    "alert_id",
                    "timestamp",
                    "username",
                    "risk_level",
                    "risk_score",
                    "source_ip",
                    "Status",
                    "Updated",
                ]
            ].rename(
                columns={
                    "alert_id": "Alert ID",
                    "timestamp": "Time",
                    "username": "User",
                    "risk_level": "Severity",
                    "risk_score": "Risk",
                    "source_ip": "Source IP",
                }
            ),
            width="stretch",
            hide_index=True,
        )
        alert_labels = {
            row.alert_id: f"{row.username} · Risk {row.risk_score} · {row.alert_id}"
            for row in incident_alerts.itertuples(index=False)
        }
        selected_alert_id = st.selectbox(
            "Select incident to update",
            incident_alerts["alert_id"].tolist(),
            format_func=lambda alert_id: alert_labels[alert_id],
            key="incident_selected_alert",
        )
        selected_incident = incident_states.get(selected_alert_id, {})
        current_status = selected_incident.get("status", "Open")
        with st.form("incident_update_form"):
            new_status = st.selectbox(
                "Investigation status",
                INCIDENT_STATUSES,
                index=INCIDENT_STATUSES.index(current_status),
            )
            incident_notes = st.text_area(
                "Analyst notes",
                value=selected_incident.get("notes", ""),
                max_chars=5000,
                help="Notes are saved locally and are not linked to an authenticated identity.",
            )
            save_incident = st.form_submit_button("Save incident update")
        if save_incident:
            try:
                save_incident_state(
                    selected_alert_id,
                    new_status,
                    incident_notes,
                )
                record_audit_action("incident_updated", selected_alert_id)
            except (OSError, ValueError) as exc:
                st.error(f"Could not save this incident update: {exc}")
            else:
                st.rerun()

elif side_page == "Reports":
    report_summary = pd.DataFrame(
        [
            {"Measure": "Authentication events", "Value": len(filtered)},
            {"Measure": "Users represented", "Value": filtered["user_id"].nunique()},
            {"Measure": "Alerts at configured threshold", "Value": len(filtered_alerts)},
            {"Measure": "Average risk score", "Value": round(float(filtered["risk_score"].mean()), 2) if not filtered.empty else 0},
            {"Measure": "Critical events", "Value": counts["Critical"]},
            {"Measure": "High-risk events", "Value": counts["High"]},
        ]
    )
    st.markdown("#### Report summary")
    st.dataframe(report_summary, width="stretch", hide_index=True)
    st.caption("Exports use the active sidebar filters and locally generated UEBA results.")
    event_col, alert_col, route_col = st.columns(3)
    with event_col:
        st.download_button(
            "Download events CSV",
            filtered.to_csv(index=False).encode("utf-8"),
            file_name="ueba_filtered_events.csv",
            mime="text/csv",
            on_click=record_audit_action,
            args=("report_download", "Filtered authentication events"),
            width="stretch",
        )
    with alert_col:
        st.download_button(
            "Download alerts CSV",
            filtered_alerts.to_csv(index=False).encode("utf-8"),
            file_name="ueba_filtered_alerts.csv",
            mime="text/csv",
            on_click=record_audit_action,
            args=("report_download", "Filtered UEBA alerts"),
            width="stretch",
        )
    geo_export = travel_report.loc[
        travel_report["timestamp"].dt.date.between(date_from, date_to)
    ].copy()
    if selected_user != "All users":
        geo_export = geo_export.loc[geo_export["username"] == selected_user]
    if selected_severity != "All severities":
        geo_export = geo_export.loc[geo_export["risk_level"] == selected_severity]
    with route_col:
        st.download_button(
            "Download route report",
            geo_export.to_csv(index=False).encode("utf-8"),
            file_name="ueba_filtered_routes.csv",
            mime="text/csv",
            on_click=record_audit_action,
            args=("report_download", "Filtered geographic routes"),
            width="stretch",
        )

elif side_page == "Audit Logs":
    st.info(
        "Audit entries are local page and report actions. The project has no "
        "authenticated user accounts, so entries identify a browser session rather than a person."
    )
    try:
        audit_events = load_audit_events()
    except (OSError, ValueError) as exc:
        st.error(f"Could not read the local audit log: {exc}")
    else:
        if audit_events.empty:
            st.info("No local audit events have been recorded yet.")
        else:
            audit_search = st.text_input(
                "Search audit events",
                placeholder="Search action, page, or session ID",
            )
            if audit_search:
                searchable = audit_events.astype(str).agg(" ".join, axis=1)
                audit_events = audit_events.loc[
                    searchable.str.contains(
                        audit_search, case=False, na=False, regex=False
                    )
                ]
            audit_events = audit_events.sort_values("timestamp", ascending=False)
            st.caption(f"{len(audit_events):,} matching audit entries")
            st.dataframe(audit_events, width="stretch", hide_index=True)
            st.download_button(
                "Download audit log",
                audit_events.to_csv(index=False).encode("utf-8"),
                file_name="ueba_audit_log.csv",
                mime="text/csv",
                on_click=record_audit_action,
                args=("audit_log_download", "Local audit events"),
            )

elif side_page == "Settings":
    st.info(
        "Settings are stored locally in data/dashboard_settings.json. "
        "This alert threshold changes dashboard alert views; it does not change model weights, "
        "risk scores, or automatically block accounts."
    )
    st.metric("Current alert threshold", f"{alert_minimum_risk}/100")
    with st.form("dashboard_settings_form"):
        configured_threshold = st.slider(
            "Minimum risk score for investigation alerts",
            min_value=0,
            max_value=100,
            value=alert_minimum_risk,
            help="The bundled detection pipeline continues to score events using its existing rules and model.",
        )
        save_settings = st.form_submit_button("Save settings")
    if save_settings:
        try:
            save_dashboard_settings(
                {"alert_minimum_risk": configured_threshold}
            )
            record_audit_action(
                "settings_updated",
                f"Alert minimum risk set to {configured_threshold}",
            )
        except (OSError, ValueError) as exc:
            st.error(f"Could not save dashboard settings: {exc}")
        else:
            st.rerun()

elif side_page == "Logs & Events":
    log_view = filtered.copy()
    filters = st.columns(3)
    statuses = filters[0].multiselect(
        "Login outcome", sorted(log_view["login_status"].dropna().unique().tolist())
    )
    location_query = filters[1].text_input("Location contains")
    ip_query = filters[2].text_input("Source IP contains")
    if statuses:
        log_view = log_view.loc[log_view["login_status"].isin(statuses)]
    if location_query:
        log_view = log_view.loc[
            log_view["location"].str.contains(
                location_query, case=False, na=False, regex=False
            )
        ]
    if ip_query:
        log_view = log_view.loc[log_view["source_ip"].str.contains(ip_query, na=False)]
    st.caption(f"{len(log_view):,} matching events")
    st.dataframe(log_view, width="stretch", hide_index=True)
    st.download_button(
        "Download filtered logs as CSV",
        log_view.to_csv(index=False).encode("utf-8"),
        file_name="ueba_filtered_logs.csv",
        mime="text/csv",
    )

elif side_page == "Metrics":
    left, right = st.columns(2)
    with left:
        fig = px.histogram(
            filtered,
            x="risk_score",
            color="risk_level",
            color_discrete_map=COLORS,
            nbins=20,
            title="Risk score distribution",
        )
        st.plotly_chart(styled_chart(fig, 340), width="stretch")
    with right:
        fig = px.scatter(
            filtered,
            x="timestamp",
            y="anomaly_score",
            color="risk_level",
            color_discrete_map=COLORS,
            hover_data=["username", "location", "risk_score"],
            title="Isolation Forest anomaly scores",
        )
        st.plotly_chart(styled_chart(fig, 340), width="stretch")
    st.dataframe(event_table(filtered, 100), width="stretch", hide_index=True)

elif side_page == "Geo Investigation":
    latest_observed = travel_report["timestamp"].max() if not travel_report.empty else None
    status_cols = st.columns([1, 1, 1, 2])
    status_cols[0].metric("Users with mapped locations", travel_report.loc[
        travel_report["latitude"].notna(), "user_id"
    ].nunique())
    status_cols[1].metric(
        "Impossible-travel alerts",
        int(travel_report["impossible_travel"].sum()) if not travel_report.empty else 0,
    )
    status_cols[2].metric(
        "Routes with distance",
        int(travel_report["distance_km"].notna().sum()) if not travel_report.empty else 0,
    )
    status_cols[3].metric(
        "Latest event observed (UTC)",
        latest_observed.strftime("%Y-%m-%d %H:%M") if latest_observed is not None else "—",
    )

    st.info(
        "The Geo page checks the local authentication CSV every 15 seconds while open. "
        "An upstream collector must write complete rows to that file; this app does not "
        "connect directly to an identity provider."
    )
    watch_local_auth_csv()
    approximate_count = int(
        travel_report["geo_confidence"].eq("Approximate synthetic demo city").sum()
    )
    if approximate_count:
        st.warning(
            "The bundled sample uses documentation-only IPs and approximate city-centre "
            "coordinates for visualization. These demo points are not used to trigger "
            "impossible-travel detections."
        )

    route_options = [
        "All observed logins",
        "Impossible travel only",
        "Mapped logins only",
    ]
    route_filter = st.selectbox("Map and report filter", route_options)
    geo_view = travel_report.loc[
        travel_report["timestamp"].dt.date.between(date_from, date_to)
    ].copy()
    if selected_user != "All users":
        geo_view = geo_view.loc[geo_view["username"] == selected_user]
    if selected_severity != "All severities":
        geo_view = geo_view.loc[geo_view["risk_level"] == selected_severity]
    if route_filter == "Impossible travel only":
        geo_view = geo_view.loc[geo_view["impossible_travel"]]
    elif route_filter == "Mapped logins only":
        geo_view = geo_view.loc[geo_view["latitude"].notna()]

    refresh_col, download_col = st.columns([1, 4])
    with refresh_col:
        if st.button("Refresh from local CSV", width="stretch"):
            run_detection()
            load_results.clear()
            load_baseline_file.clear()
            st.session_state["ueba_geo_csv_state"] = _local_csv_state()
            st.session_state.pop("ueba_geo_csv_pending", None)
            st.rerun()
    if not geo_view.empty:
        map_view = (
            geo_view.sort_values("timestamp")
            .groupby("user_id", as_index=False)
            .tail(1)
        )
        if map_view["latitude"].notna().any():
            st.plotly_chart(
                travel_map(map_view),
                width="stretch",
                config={"displayModeBar": False, "scrollZoom": True},
            )
        else:
            st.info(
                "No trusted or demo coordinates are available for the selected events. "
                "Provide latitude/longitude with geo_reliable=true or geolocation_accuracy_km "
                "of 50 or less to plot real event locations."
            )

        report_columns = [
            "timestamp",
            "username",
            "previous_location",
            "location",
            "previous_source_ip",
            "source_ip",
            "destination_ip",
            "distance_km",
            "elapsed_minutes",
            "speed_kmh",
            "geo_confidence",
            "impossible_travel",
            "risk_score",
            "detection_reasons",
        ]
        report_table = geo_view[report_columns].sort_values(
            "timestamp", ascending=False
        ).copy()
        report_table["timestamp"] = report_table["timestamp"].dt.strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )
        report_table = report_table.rename(
            columns={
                "timestamp": "Login time",
                "username": "User",
                "previous_location": "From location",
                "location": "To location",
                "previous_source_ip": "Previous source IP",
                "source_ip": "Current source IP",
                "destination_ip": "Destination IP (if logged)",
                "distance_km": "Distance km",
                "elapsed_minutes": "Elapsed min",
                "speed_kmh": "Estimated km/h",
                "geo_confidence": "Location confidence",
                "impossible_travel": "Impossible travel",
                "risk_score": "Risk",
                "detection_reasons": "Detection reason",
            }
        )
        st.dataframe(
            report_table.head(100),
            width="stretch",
            hide_index=True,
        )
        with download_col:
            st.download_button(
                "Download filtered route report",
                geo_view.to_csv(index=False).encode("utf-8"),
                file_name="ueba_geo_travel_report.csv",
                mime="text/csv",
                width="stretch",
            )
        st.caption(
            "Source IP is the connecting client. Destination IP is shown only when the "
            "application/server endpoint was included in the event; it is not inferred."
        )
    else:
        st.info("No login routes match the current filters.")
