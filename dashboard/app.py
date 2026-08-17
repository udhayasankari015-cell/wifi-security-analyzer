import json
import io
import csv
from pathlib import Path

import pandas as pd
import streamlit as st
import plotly.express as px
import plotly.graph_objects as go


# ============================================================
# PAGE CONFIGURATION
# ============================================================

st.set_page_config(
    page_title="Wi-Fi Security Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


# ============================================================
# DARK THEME
# ============================================================

st.markdown(
    """
    <style>
    .stApp {
        background-color: #050816;
    }

    [data-testid="stSidebar"] {
        background-color: #080D19;
    }

    [data-testid="stMetric"] {
        background-color: #0D1628;
        border: 1px solid #263653;
        border-radius: 16px;
        padding: 18px;
    }

    [data-testid="stMetricLabel"] {
        color: #94A3B8 !important;
    }

    [data-testid="stMetricValue"] {
        color: #F8FAFC !important;
        font-weight: 800;
    }

    h1, h2, h3 {
        color: #F8FAFC !important;
    }

    .stCaption {
        color: #64748B !important;
    }

    </style>
    """,
    unsafe_allow_html=True
)


# ============================================================
# FIND PROJECT ROOT
# ============================================================

CURRENT_FILE = Path(__file__).resolve()

PROJECT_ROOT = CURRENT_FILE.parent.parent

RESULT_FILE = PROJECT_ROOT / "output" / "scan_results.json"


# ============================================================
# LOAD RESULTS
# ============================================================

if not RESULT_FILE.exists():

    st.error(
        "Scan results were not found."
    )

    st.info(
        "Please run 'python run_analysis.py' "
        "from the project root first."
    )

    st.stop()


try:

    with open(
        RESULT_FILE,
        "r",
        encoding="utf-8"
    ) as file:

        raw_data = json.load(file)

except Exception as error:

    st.error(
        "Unable to read scan_results.json."
    )

    st.exception(error)

    st.stop()


# ============================================================
# NORMALIZE DATA
# ============================================================

if isinstance(raw_data, dict):

    if "networks" in raw_data:

        raw_networks = raw_data["networks"]

    elif "results" in raw_data:

        raw_networks = raw_data["results"]

    else:

        raw_networks = [raw_data]

else:

    raw_networks = raw_data


if not isinstance(raw_networks, list):

    st.error(
        "Invalid scan result format."
    )

    st.stop()


records = []


for network in raw_networks:

    if not isinstance(network, dict):
        continue

    vulnerabilities = network.get(
        "vulnerabilities",
        []
    )

    if not isinstance(
        vulnerabilities,
        list
    ):

        vulnerabilities = []


    try:

        score = int(
            network.get(
                "score",
                0
            )
        )

    except:

        score = 0


    try:

        signal = int(
            network.get(
                "signal",
                0
            )
        )

    except:

        signal = 0


    try:

        frequency = int(
            network.get(
                "frequency",
                0
            )
        )

    except:

        frequency = 0


    # Detect band if not already available

    band = network.get(
        "band",
        ""
    )

    if not band:

        if 2400 <= frequency <= 2500:

            band = "2.4 GHz"

        elif 4900 <= frequency <= 5900:

            band = "5 GHz"

        else:

            band = "Unknown"


    records.append(
        {
            "SSID": network.get(
                "ssid",
                "Unknown"
            ),

            "BSSID": network.get(
                "bssid",
                "Unknown"
            ),

            "Channel": network.get(
                "channel",
                "Unknown"
            ),

            "Frequency": frequency,

            "Signal": signal,

            "Security": network.get(
                "security",
                "Unknown"
            ),

            "Cipher": network.get(
                "cipher",
                "Unknown"
            ),

            "Band": band,

            "Score": score,

            "Rating": network.get(
                "rating",
                "UNKNOWN"
            ),

            "Vulnerabilities": vulnerabilities
        }
    )


if not records:

    st.warning(
        "No networks were found in the scan results."
    )

    st.stop()


df = pd.DataFrame(records)


# ============================================================
# CREATE FINDINGS TABLE
# ============================================================

findings = []


for record in records:

    for vulnerability in record[
        "Vulnerabilities"
    ]:

        if isinstance(
            vulnerability,
            dict
        ):

            severity = str(
                vulnerability.get(
                    "severity",
                    "UNKNOWN"
                )
            ).upper()

            name = vulnerability.get(
                "name",
                "Unknown vulnerability"
            )

        else:

            severity = "UNKNOWN"

            name = str(
                vulnerability
            )


        findings.append(
            {
                "SSID": record["SSID"],
                "Severity": severity,
                "Finding": name
            }
        )


if findings:

    findings_df = pd.DataFrame(
        findings
    )

else:

    findings_df = pd.DataFrame(
        columns=[
            "SSID",
            "Severity",
            "Finding"
        ]
    )


# ============================================================
# SUMMARY VALUES
# ============================================================

total_networks = len(df)

average_score = int(
    df["Score"].mean()
)

strong_count = int(
    (
        df["Rating"].str.upper()
        == "STRONG"
    ).sum()
)

good_count = int(
    (
        df["Rating"].str.upper()
        == "GOOD"
    ).sum()
)

fair_count = int(
    (
        df["Rating"].str.upper()
        == "FAIR"
    ).sum()
)

weak_count = int(
    (
        df["Rating"].str.upper()
        == "WEAK"
    ).sum()
)

critical_count = int(
    (
        df["Rating"].str.upper()
        == "CRITICAL"
    ).sum()
)


high_count = int(
    (
        findings_df["Severity"]
        == "HIGH"
    ).sum()
)

medium_count = int(
    (
        findings_df["Severity"]
        == "MEDIUM"
    ).sum()
)

low_count = int(
    (
        findings_df["Severity"]
        == "LOW"
    ).sum()
)


# ============================================================
# SIDEBAR
# ============================================================

with st.sidebar:

    st.title(
        "🛡️ Wi-Fi Analyzer"
    )

    st.caption(
        "Security Intelligence Platform"
    )

    st.divider()

    st.subheader(
        "Dashboard"
    )

    page = st.radio(
        "Navigation",
        [
            "🏠 Overview",
            "📡 Networks",
            "📊 Analytics",
            "🔍 Network Inspector",
            "⚠️ Vulnerabilities",
            "📄 Reports"
        ],
        label_visibility="collapsed"
    )

    st.divider()

    st.subheader(
        "System Status"
    )

    st.success(
        "🟢 Scanner Online"
    )

    st.caption(
        f"{total_networks} networks analyzed"
    )

    st.caption(
        f"{len(findings)} security findings"
    )

    st.divider()

    st.caption(
        "Authorized passive Wi-Fi security analysis"
    )


# ============================================================
# PROFESSIONAL HEADER
# ============================================================

st.title(
    "🛡️ Wi-Fi Security Analyzer"
)

st.subheader(
    "Network Security Intelligence Dashboard"
)

st.success(
    "🟢 SYSTEM ONLINE   |   SECURITY ANALYSIS ACTIVE"
)


# ============================================================
# OVERVIEW
# ============================================================

if page == "🏠 Overview":

    st.header(
        "Security Overview"
    )

    st.caption(
        "Real-time summary of the analyzed wireless environment."
    )

    # --------------------------------------------------------
    # METRIC CARDS
    # --------------------------------------------------------

    c1, c2, c3, c4 = st.columns(4)

    with c1:

        st.metric(
            "📡 Networks",
            total_networks
        )

    with c2:

        st.metric(
            "🛡️ Average Score",
            f"{average_score}/100"
        )

    with c3:

        st.metric(
            "🟢 Strong Networks",
            strong_count
        )

    with c4:

        st.metric(
            "🔴 High Risk",
            high_count
        )


    st.divider()


    # --------------------------------------------------------
    # SECURITY GAUGE
    # --------------------------------------------------------

    left, right = st.columns(
        [1, 1]
    )


    with left:

        st.subheader(
            "Overall Security Score"
        )

        if average_score >= 80:

            gauge_color = "#22C55E"

        elif average_score >= 60:

            gauge_color = "#F59E0B"

        else:

            gauge_color = "#EF4444"


        gauge = go.Figure(
            go.Indicator(
                mode="gauge+number",
                value=average_score,

                number={
                    "suffix": "/100",
                    "font": {
                        "size": 42,
                        "color": "#F8FAFC"
                    }
                },

                gauge={
                    "axis": {
                        "range": [
                            0,
                            100
                        ]
                    },

                    "bar": {
                        "color": gauge_color
                    },

                    "bgcolor": "#111827",

                    "steps": [
                        {
                            "range": [
                                0,
                                40
                            ],
                            "color": "#3B1515"
                        },

                        {
                            "range": [
                                40,
                                60
                            ],
                            "color": "#3B2A0F"
                        },

                        {
                            "range": [
                                60,
                                80
                            ],
                            "color": "#20331F"
                        },

                        {
                            "range": [
                                80,
                                100
                            ],
                            "color": "#12321E"
                        }
                    ]
                }
            )
        )


        gauge.update_layout(
            height=430,
            margin=dict(
                l=20,
                r=20,
                t=50,
                b=20
            ),
            paper_bgcolor="#0D1628",
            font_color="#F8FAFC"
        )


        st.plotly_chart(
            gauge,
            use_container_width=True
        )


    # --------------------------------------------------------
    # RATING DONUT
    # --------------------------------------------------------

    with right:

        st.subheader(
            "Security Rating Distribution"
        )


        rating_df = pd.DataFrame(
            {
                "Rating": [
                    "STRONG",
                    "GOOD",
                    "FAIR",
                    "WEAK",
                    "CRITICAL"
                ],

                "Count": [
                    strong_count,
                    good_count,
                    fair_count,
                    weak_count,
                    critical_count
                ]
            }
        )


        rating_df = rating_df[
            rating_df["Count"] > 0
        ]


        if not rating_df.empty:

            rating_chart = px.pie(
                rating_df,

                names="Rating",

                values="Count",

                hole=0.58,

                color="Rating",

                color_discrete_map={
                    "STRONG": "#22C55E",
                    "GOOD": "#3B82F6",
                    "FAIR": "#F59E0B",
                    "WEAK": "#F97316",
                    "CRITICAL": "#EF4444"
                }
            )


            rating_chart.update_layout(
                height=430,
                margin=dict(
                    l=20,
                    r=20,
                    t=50,
                    b=20
                ),
                paper_bgcolor="#0D1628",
                font_color="#F8FAFC",
                legend=dict(
                    orientation="h",
                    y=-0.1
                )
            )


            st.plotly_chart(
                rating_chart,
                use_container_width=True
            )

        else:

            st.info(
                "No rating data available."
            )


    # --------------------------------------------------------
    # NETWORK SECURITY SCORE
    # --------------------------------------------------------

    st.subheader(
        "📊 Network Security Scores"
    )


    score_df = df.sort_values(
        "Score"
    )


    score_chart = px.bar(
        score_df,

        x="Score",

        y="SSID",

        orientation="h",

        text="Score",

        color="Rating",

        color_discrete_map={
            "STRONG": "#22C55E",
            "GOOD": "#3B82F6",
            "FAIR": "#F59E0B",
            "WEAK": "#F97316",
            "CRITICAL": "#EF4444"
        }
    )


    score_chart.update_traces(
        textposition="outside",
        textfont_size=14
    )


    score_chart.update_layout(
        height=max(
            450,
            total_networks * 90
        ),

        paper_bgcolor="#0D1628",

        plot_bgcolor="#0D1628",

        font_color="#F8FAFC",

        xaxis=dict(
            range=[
                0,
                110
            ],

            gridcolor="#263653",

            title="Security Score"
        ),

        yaxis=dict(
            title=""
        ),

        margin=dict(
            l=30,
            r=50,
            t=40,
            b=40
        )
    )


    st.plotly_chart(
        score_chart,
        use_container_width=True
    )


    # --------------------------------------------------------
    # SIGNAL STRENGTH
    # --------------------------------------------------------

    st.subheader(
        "📶 Signal Strength"
    )


    signal_chart = px.bar(
        df,

        x="SSID",

        y="Signal",

        text="Signal"
    )


    signal_chart.update_traces(
        marker_color="#06B6D4",
        textposition="outside",
        textfont_size=13
    )


    signal_chart.update_layout(
        height=450,

        paper_bgcolor="#0D1628",

        plot_bgcolor="#0D1628",

        font_color="#F8FAFC",

        yaxis=dict(
            title="Signal (dBm)",
            gridcolor="#263653"
        ),

        xaxis=dict(
            title=""
        )
    )


    st.plotly_chart(
        signal_chart,
        use_container_width=True
    )


    # --------------------------------------------------------
    # SECURITY FINDINGS
    # --------------------------------------------------------

    st.subheader(
        "🚨 Security Findings"
    )


    if findings_df.empty:

        st.success(
            "✅ No major vulnerabilities detected."
        )

    else:

        for _, row in findings_df.iterrows():

            severity = row[
                "Severity"
            ]

            finding = row[
                "Finding"
            ]

            ssid = row[
                "SSID"
            ]


            if severity == "HIGH":

                st.error(
                    f"🔴 HIGH  |  {ssid}  |  {finding}"
                )

            elif severity == "MEDIUM":

                st.warning(
                    f"🟠 MEDIUM  |  {ssid}  |  {finding}"
                )

            else:

                st.info(
                    f"🔵 {severity}  |  {ssid}  |  {finding}"
                )


# ============================================================
# NETWORKS
# ============================================================

elif page == "📡 Networks":

    st.header(
        "📡 Detected Networks"
    )

    st.caption(
        "Wireless access points discovered by the analyzer."
    )


    display_df = df[
        [
            "SSID",
            "BSSID",
            "Security",
            "Cipher",
            "Signal",
            "Frequency",
            "Band",
            "Channel",
            "Score",
            "Rating"
        ]
    ]


    st.dataframe(
        display_df,
        use_container_width=True,
        hide_index=True,
        height=500
    )


    st.subheader(
        "Network Security Map"
    )


    scatter = px.scatter(
        df,

        x="Signal",

        y="Score",

        size="Score",

        color="Rating",

        hover_name="SSID",

        hover_data=[
            "Security",
            "Cipher",
            "Band",
            "Frequency"
        ],

        color_discrete_map={
            "STRONG": "#22C55E",
            "GOOD": "#3B82F6",
            "FAIR": "#F59E0B",
            "WEAK": "#F97316",
            "CRITICAL": "#EF4444"
        }
    )


    scatter.update_layout(
        height=550,

        paper_bgcolor="#0D1628",

        plot_bgcolor="#0D1628",

        font_color="#F8FAFC",

        xaxis=dict(
            title="Signal (dBm)",
            gridcolor="#263653"
        ),

        yaxis=dict(
            title="Security Score",
            gridcolor="#263653"
        )
    )


    st.plotly_chart(
        scatter,
        use_container_width=True
    )


# ============================================================
# ANALYTICS
# ============================================================

elif page == "📊 Analytics":

    st.header(
        "📊 Security Analytics"
    )

    st.caption(
        "Visual analysis of security types, bands and vulnerabilities."
    )


    col1, col2 = st.columns(2)


    # --------------------------------------------------------
    # SECURITY TYPES
    # --------------------------------------------------------

    with col1:

        st.subheader(
            "🔐 Security Types"
        )


        security_df = (
            df["Security"]
            .value_counts()
            .reset_index()
        )


        security_df.columns = [
            "Security",
            "Count"
        ]


        security_chart = px.pie(
            security_df,

            names="Security",

            values="Count",

            hole=0.55
        )


        security_chart.update_layout(
            height=450,

            paper_bgcolor="#0D1628",

            font_color="#F8FAFC"
        )


        st.plotly_chart(
            security_chart,
            use_container_width=True
        )


    # --------------------------------------------------------
    # BANDS
    # --------------------------------------------------------

    with col2:

        st.subheader(
            "📡 Frequency Bands"
        )


        band_df = (
            df["Band"]
            .value_counts()
            .reset_index()
        )


        band_df.columns = [
            "Band",
            "Count"
        ]


        band_chart = px.bar(
            band_df,

            x="Band",

            y="Count",

            text="Count"
        )


        band_chart.update_traces(
            marker_color="#8B5CF6",
            textposition="outside"
        )


        band_chart.update_layout(
            height=450,

            paper_bgcolor="#0D1628",

            plot_bgcolor="#0D1628",

            font_color="#F8FAFC",

            yaxis=dict(
                gridcolor="#263653"
            )
        )


        st.plotly_chart(
            band_chart,
            use_container_width=True
        )


    # --------------------------------------------------------
    # VULNERABILITY SEVERITY
    # --------------------------------------------------------

    if not findings_df.empty:

        st.subheader(
            "⚠️ Vulnerability Severity"
        )


        severity_df = (
            findings_df[
                "Severity"
            ]
            .value_counts()
            .reset_index()
        )


        severity_df.columns = [
            "Severity",
            "Count"
        ]


        severity_chart = px.bar(
            severity_df,

            x="Severity",

            y="Count",

            text="Count",

            color="Severity",

            color_discrete_map={
                "HIGH": "#EF4444",
                "MEDIUM": "#F59E0B",
                "LOW": "#06B6D4"
            }
        )


        severity_chart.update_traces(
            textposition="outside"
        )


        severity_chart.update_layout(
            height=450,

            paper_bgcolor="#0D1628",

            plot_bgcolor="#0D1628",

            font_color="#F8FAFC",

            yaxis=dict(
                gridcolor="#263653"
            )
        )


        st.plotly_chart(
            severity_chart,
            use_container_width=True
        )


    # --------------------------------------------------------
    # SIGNAL VS SCORE
    # --------------------------------------------------------

    st.subheader(
        "📈 Signal vs Security Score"
    )


    signal_score_chart = px.scatter(
        df,

        x="Signal",

        y="Score",

        color="Rating",

        size="Score",

        hover_name="SSID",

        color_discrete_map={
            "STRONG": "#22C55E",
            "GOOD": "#3B82F6",
            "FAIR": "#F59E0B",
            "WEAK": "#F97316",
            "CRITICAL": "#EF4444"
        }
    )


    signal_score_chart.update_layout(
        height=500,

        paper_bgcolor="#0D1628",

        plot_bgcolor="#0D1628",

        font_color="#F8FAFC",

        xaxis=dict(
            title="Signal (dBm)",
            gridcolor="#263653"
        ),

        yaxis=dict(
            title="Security Score",
            gridcolor="#263653"
        )
    )


    st.plotly_chart(
        signal_score_chart,
        use_container_width=True
    )


# ============================================================
# NETWORK INSPECTOR
# ============================================================

elif page == "🔍 Network Inspector":

    st.header(
        "🔍 Network Inspector"
    )


    selected_ssid = st.selectbox(
        "Select a network",
        df["SSID"].tolist()
    )


    selected = df[
        df["SSID"] == selected_ssid
    ].iloc[0]


    score = int(
        selected["Score"]
    )


    rating = str(
        selected["Rating"]
    ).upper()


    if rating == "STRONG":

        st.success(
            f"🟢 {selected_ssid} — STRONG — {score}/100"
        )

    elif rating == "GOOD":

        st.info(
            f"🔵 {selected_ssid} — GOOD — {score}/100"
        )

    elif rating == "FAIR":

        st.warning(
            f"🟠 {selected_ssid} — FAIR — {score}/100"
        )

    else:

        st.error(
            f"🔴 {selected_ssid} — {rating} — {score}/100"
        )


    c1, c2, c3, c4 = st.columns(4)


    with c1:

        st.metric(
            "Security",
            selected["Security"]
        )


    with c2:

        st.metric(
            "Signal",
            selected["Signal"]
        )


    with c3:

        st.metric(
            "Frequency",
            f"{selected['Frequency']} MHz"
        )


    with c4:

        st.metric(
            "Channel",
            selected["Channel"]
        )


    st.subheader(
        "Access Point Details"
    )


    details = pd.DataFrame(
        {
            "Property": [
                "SSID",
                "BSSID",
                "Security",
                "Cipher",
                "Channel",
                "Frequency",
                "Band",
                "Signal",
                "Score",
                "Rating"
            ],

            "Value": [
                selected["SSID"],
                selected["BSSID"],
                selected["Security"],
                selected["Cipher"],
                selected["Channel"],
                f"{selected['Frequency']} MHz",
                selected["Band"],
                selected["Signal"],
                f"{score}/100",
                rating
            ]
        }
    )


    st.dataframe(
        details,
        use_container_width=True,
        hide_index=True
    )


    st.subheader(
        "Security Findings"
    )


    network_vulnerabilities = selected[
        "Vulnerabilities"
    ]


    if not network_vulnerabilities:

        st.success(
            "✅ No major vulnerabilities detected."
        )

    else:

        for vulnerability in network_vulnerabilities:

            if isinstance(
                vulnerability,
                dict
            ):

                severity = str(
                    vulnerability.get(
                        "severity",
                        "UNKNOWN"
                    )
                ).upper()

                name = vulnerability.get(
                    "name",
                    "Unknown vulnerability"
                )

            else:

                severity = "UNKNOWN"

                name = str(
                    vulnerability
                )


            if severity == "HIGH":

                st.error(
                    f"🔴 HIGH — {name}"
                )

            elif severity == "MEDIUM":

                st.warning(
                    f"🟠 MEDIUM — {name}"
                )

            else:

                st.info(
                    f"🔵 {severity} — {name}"
                )


# ============================================================
# VULNERABILITIES
# ============================================================

elif page == "⚠️ Vulnerabilities":

    st.header(
        "⚠️ Vulnerability Center"
    )

    st.caption(
        "Security issues detected during analysis."
    )


    c1, c2, c3 = st.columns(3)


    with c1:

        st.metric(
            "🔴 HIGH",
            high_count
        )


    with c2:

        st.metric(
            "🟠 MEDIUM",
            medium_count
        )


    with c3:

        st.metric(
            "🔵 LOW",
            low_count
        )


    st.divider()


    if findings_df.empty:

        st.success(
            "✅ No vulnerabilities detected."
        )

    else:

        for _, row in findings_df.iterrows():

            severity = row[
                "Severity"
            ]

            ssid = row[
                "SSID"
            ]

            finding = row[
                "Finding"
            ]


            if severity == "HIGH":

                st.error(
                    f"🔴 HIGH | {ssid} | {finding}"
                )

            elif severity == "MEDIUM":

                st.warning(
                    f"🟠 MEDIUM | {ssid} | {finding}"
                )

            else:

                st.info(
                    f"🔵 {severity} | {ssid} | {finding}"
                )


# ============================================================
# REPORTS
# ============================================================

elif page == "📄 Reports":

    st.header(
        "📄 Security Reports"
    )

    st.caption(
        "Export the results of the current security analysis."
    )


    # --------------------------------------------------------
    # JSON REPORT
    # --------------------------------------------------------

    json_report = json.dumps(
        raw_data,
        indent=4
    )


    # --------------------------------------------------------
    # CSV REPORT
    # --------------------------------------------------------

    csv_buffer = io.StringIO()

    writer = csv.writer(
        csv_buffer
    )


    writer.writerow(
        [
            "SSID",
            "BSSID",
            "Security",
            "Cipher",
            "Signal",
            "Frequency",
            "Band",
            "Channel",
            "Score",
            "Rating",
            "Vulnerabilities"
        ]
    )


    for record in records:

        vulnerability_names = []


        for vulnerability in record[
            "Vulnerabilities"
        ]:

            if isinstance(
                vulnerability,
                dict
            ):

                vulnerability_names.append(
                    vulnerability.get(
                        "name",
                        "Unknown"
                    )
                )

            else:

                vulnerability_names.append(
                    str(
                        vulnerability
                    )
                )


        writer.writerow(
            [
                record["SSID"],
                record["BSSID"],
                record["Security"],
                record["Cipher"],
                record["Signal"],
                record["Frequency"],
                record["Band"],
                record["Channel"],
                record["Score"],
                record["Rating"],
                "; ".join(
                    vulnerability_names
                )
            ]
        )


    # --------------------------------------------------------
    # REPORT BUTTONS
    # --------------------------------------------------------

    c1, c2 = st.columns(2)


    with c1:

        st.subheader(
            "📋 JSON Report"
        )

        st.write(
            "Complete scan results in JSON format."
        )

        st.download_button(
            label="⬇️ Download JSON Report",
            data=json_report,
            file_name="wifi_security_report.json",
            mime="application/json",
            use_container_width=True
        )


    with c2:

        st.subheader(
            "📊 CSV Report"
        )

        st.write(
            "Network analysis in spreadsheet format."
        )

        st.download_button(
            label="⬇️ Download CSV Report",
            data=csv_buffer.getvalue(),
            file_name="wifi_security_report.csv",
            mime="text/csv",
            use_container_width=True
        )


    st.divider()


    st.subheader(
        "📌 Executive Summary"
    )


    c1, c2, c3, c4 = st.columns(4)


    with c1:

        st.metric(
            "Networks",
            total_networks
        )


    with c2:

        st.metric(
            "Average Score",
            f"{average_score}/100"
        )


    with c3:

        st.metric(
            "Findings",
            len(findings)
        )


    with c4:

        st.metric(
            "High Risk",
            high_count
        )


    st.info(
        "This report is generated from the authorized "
        "Wi-Fi security analysis results."
    )


# ============================================================
# FOOTER
# ============================================================

st.divider()

st.caption(
    "🛡️ Wi-Fi Security Analyzer  |  "
    "Group G — WiFi Hack  |  "
    "Authorized Passive Security Analysis"
)
