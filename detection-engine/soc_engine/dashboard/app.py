"""The read-only SOC dashboard (Phase 12). Start it with: python -m soc_engine.dashboard

Streamlit runs this script from top to bottom every time the user changes a choice.
Two safety rules, both checked by tests/test_dashboard.py:
- Read-only: no buttons, forms or uploads, and nothing from soc_engine.response is imported.
- Log values are attacker-controlled. They are shown only in tables (st.dataframe) and plain
  text (st.text), which never render Markdown or HTML. Headings and captions use fixed text.
"""

from pathlib import Path

import altair as alt
import streamlit as st

from soc_engine.dashboard import data

BAR_SIZE = 20  # px: thin bars (at most 24 px), so air separates the rows
ROW_HEIGHT = 36  # px for each bar's row
AXIS_BAND = 44  # px for the value axis below the bars, so its labels are never cut off

st.set_page_config(page_title="SOC dashboard", layout="wide")


# st.cache_data is a decorator: it wraps the function and remembers its result for the same
# arguments, so the engine runs once per dataset instead of on every click.
@st.cache_data(show_spinner="Running the detection engine on the logs ...")
def load(files: tuple[str, ...], baseline: tuple[str, ...]) -> data.Results:
    dataset = data.Dataset("", tuple(Path(name) for name in files), tuple(Path(name) for name in baseline))
    return data.analyse(dataset)


def bar_chart(rows: list[dict], category: str, value: str) -> alt.Chart:
    """Horizontal bars for one series. The colour is the theme's first chart colour, set for the
    light and the dark theme in .streamlit/config.toml, so this code names no colour."""
    # Hovering over a bar lightens it; the tooltip shows the category and the value.
    hover = alt.selection_point(name="hover", fields=[category], on="pointerover", clear="pointerout", empty=False)
    return (
        alt.Chart(alt.Data(values=rows))
        .mark_bar(size=BAR_SIZE, cornerRadiusEnd=4)  # rounded at the value end, square at the baseline
        .encode(
            y=alt.Y(f"{category}:N", sort=[row[category] for row in rows], title=None),
            x=alt.X(f"{value}:Q", title=value.capitalize(), axis=alt.Axis(format="d", tickMinStep=1)),
            opacity=alt.when(hover).then(alt.value(0.75)).otherwise(alt.value(1.0)),
            tooltip=[alt.Tooltip(f"{category}:N"), alt.Tooltip(f"{value}:Q")],
        )
        .add_params(hover)
        .properties(height=ROW_HEIGHT * len(rows) + AXIS_BAND)
    )


def chart_with_table(rows: list[dict], category: str, value: str) -> None:
    st.altair_chart(bar_chart(rows, category, value), width="stretch")
    with st.expander("Table view"):  # with: everything indented below goes inside the expander
        st.dataframe(rows, hide_index=True)


def show_table(rows: list[dict], empty_note: str) -> None:
    if rows:
        st.dataframe(rows, hide_index=True)
    else:
        st.text(empty_note)


def show_results(results: data.Results, wazuh_alerts: tuple[dict, ...] | None = None) -> None:
    """The tabs with the engine's results; with wazuh_alerts (live feed) also a Wazuh alerts tab."""
    reports = list(results.reports)
    if wazuh_alerts is None:
        tabs = st.tabs(["Overview", "Authentication", "Processes", "Network", "Incidents", "ATT&CK"])
    else:  # live feed: one more tab with Wazuh's own alerts, for comparison
        tabs = st.tabs(["Overview", "Authentication", "Processes", "Network", "Incidents", "ATT&CK", "Wazuh alerts"])
        with tabs[6]:
            st.subheader("Latest Wazuh alerts")
            st.caption("The newest Wazuh alerts the feed read, newest first: Wazuh's own detections, next to the "
                       "engine's alerts and incidents in the other tabs. Descriptions are plain text from Wazuh.")
            show_table(list(wazuh_alerts), "No Wazuh alerts read yet.")
    overview_tab, auth_tab, process_tab, network_tab, incident_tab, attack_tab = tabs[:6]

    with overview_tab:
        counts = data.overview(results)
        tiles = st.columns(4)
        tiles[0].metric("Events", f"{counts['events']:,}", border=True)  # :, adds thousands separators
        tiles[1].metric("Alerts", f"{counts['alerts']:,}", border=True)
        tiles[2].metric("Incidents", f"{counts['incidents']:,}", border=True)
        tiles[3].metric("P1 and P2 incidents", f"{counts['urgent']:,}", border=True)

        left, middle, right = st.columns(3)
        with left:
            st.subheader("Events by log source")
            if results.events_by_source:
                chart_with_table(list(results.events_by_source), "log source", "events")
            else:
                st.text("No events.")
        with middle:
            st.subheader("Alerts by severity")
            chart_with_table(data.alerts_by_severity(reports), "severity", "alerts")
        with right:
            st.subheader("Incidents by priority")
            chart_with_table(data.incidents_by_priority(reports), "priority", "incidents")

        st.subheader("All alerts")
        show_table(data.alert_rows(reports), "No alerts in this dataset.")

    with auth_tab:
        failed = list(results.failed_logons)
        st.subheader("Failed logons by account")
        if failed:
            chart_with_table(data.failures_by_account(failed), "account", "failures")
            st.subheader("Failed logons (Security 4625) by account, source and reason")
            st.dataframe(failed, hide_index=True)
        else:
            st.text("No failed logons (Security 4625) in this dataset.")
        st.subheader("Authentication and account alerts")
        show_table(data.alert_rows(reports, data.AUTHENTICATION_RULES), "No authentication or account alerts.")

    with process_tab:
        st.subheader("Suspicious processes and persistence")
        st.caption("Alerts from the PowerShell rules (Sysmon 1, Security 4688, PowerShell 4104) and the "
                   "persistence rules (Security 4698 and 4697, System 7045, Sysmon 11 and 13).")
        show_table(data.alert_rows(reports, data.PROCESS_RULES), "No process or persistence alerts in this dataset.")

    with network_tab:
        st.subheader("Network alerts")
        st.caption("Alerts from the network rules (Sysmon 3 connections and Sysmon 22 DNS queries).")
        show_table(data.alert_rows(reports, data.NETWORK_RULES), "No network alerts in this dataset.")

    with incident_tab:
        rows = data.incident_rows(reports)
        st.subheader("Incidents")
        if not rows:
            st.text("No incidents in this dataset.")
        else:
            st.dataframe(rows, hide_index=True)
            chosen = st.selectbox("Incident to open", [row["incident"] for row in rows], key="incident")
            report = data.find_report(reports, chosen)
            st.text(data.incident_text(report))
            st.subheader("Timeline")
            show_table(data.timeline_rows(report), "No events.")
            st.subheader("Alerts")
            show_table(data.alert_rows([report]), "No alerts.")
            st.subheader("Why this severity and confidence")
            show_table(data.score_rows(report), "No score factors.")
            st.subheader("False-positive review")
            show_table(data.review_rows(report), "No review.")
            st.subheader("Threat intelligence")
            show_table(data.intel_rows(report), "No indicator matched a feed. No match is not proof of safety.")
            st.subheader("ATT&CK techniques")
            show_table(data.technique_rows([report]), "No technique mapped.")

    with attack_tab:
        st.subheader("MITRE ATT&CK techniques")
        st.caption("Techniques the engine mapped, with the alerts and evidence events behind each mapping.")
        show_table(data.technique_rows(reports), "No technique mapped in this dataset.")
        if reports:
            st.text(f"ATT&CK data: {reports[0]['attack_version']}. {reports[0]['attack_copyright']}")


# ---------------------------------------------------------------- page

st.title("SOC dashboard")
st.caption("A read-only view of the detection engine's results. It cannot change any system: response "
           "actions run separately, as a dry run (python -m soc_engine.response). Every value taken "
           "from a log is shown as plain text.")

if data.demo_mode():
    st.warning("Demo data. This hosted demo shows only public attack datasets (EVTX-ATTACK-SAMPLES and "
               "OTRF Security-Datasets), pinned and checked by SHA-256. It is not connected to any live "
               "system, and no lab or private logs are included.")

datasets = data.available_datasets()
if not datasets:
    st.error("No public dataset files are available yet. Reload the page in a minute.")
    st.stop()
labels = [dataset.label for dataset in datasets]
choice = st.selectbox("Dataset", labels, key="dataset")
dataset = datasets[labels.index(choice)]


if dataset.live is not None:
    st.caption("Live lab feed: python -m soc_engine.live reads the Wazuh alerts every few seconds and runs the "
               "engine on the Windows events inside them. This page reloads its results every 5 seconds.")

    # A fragment is a part of the page that reruns on its own: run_every reruns it on a timer,
    # so the live results refresh without the rest of the page (or the analyst's choices) resetting.
    @st.fragment(run_every=data.LIVE_REFRESH_SECONDS)
    def live_page() -> None:
        view = data.load_live(dataset.live)
        if view is None:
            st.info("Waiting for the live feed: no results yet. Start it with python -m soc_engine.live "
                    "(see the README). This page checks again every 5 seconds.")
            return
        if view.error:
            st.error("The feed's last poll failed. It keeps the last good results and tries again.")
            st.text(view.error)
        if view.stale:
            st.warning("The feed has not written for over 30 seconds. Is python -m soc_engine.live still running?")
        with st.expander("Feed status"):
            st.dataframe(list(view.status), hide_index=True)
        show_results(view.results, view.wazuh_alerts)

    live_page()
else:
    try:
        results = load(tuple(str(path) for path in dataset.files), tuple(str(path) for path in dataset.baseline))
    except (OSError, ValueError) as error:
        st.error("The engine could not read these logs.")
        st.text(str(error))
        st.stop()
    show_results(results)
