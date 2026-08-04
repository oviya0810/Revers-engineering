"""
app.py
Android APK Malware Analyzer — Streamlit Web Interface
For educational and research purposes only.
"""

import os
import sys
import time
import tempfile
import json
import datetime

import streamlit as st
import pandas as pd
import plotly.graph_objects as go
import plotly.express as px

# ── Local modules ─────────────────────────────────────────────────────────────
sys.path.insert(0, os.path.dirname(__file__))
from apk_analyzer  import APKAnalyzer
from model_training import train_model, predict, FEATURE_COLUMNS
from report_generator import generate_pdf_report

# ─────────────────────────────────────────────────────────────────────────────
# Page config
# ─────────────────────────────────────────────────────────────────────────────
st.set_page_config(
    page_title="APK Malware Analyzer",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────────────────────────────────────
# Custom CSS
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;700&family=Sora:wght@300;400;600;800&display=swap');

    html, body, [class*="css"] {
        font-family: 'Sora', sans-serif;
    }

    /* ── Dark sidebar ── */
    [data-testid="stSidebar"] {
        background: linear-gradient(180deg, #0d1117 0%, #161b22 100%);
        border-right: 1px solid #30363d;
    }
    [data-testid="stSidebar"] * { color: #c9d1d9 !important; }

    /* ── Top banner ── */
    .banner {
        background: linear-gradient(135deg, #0d1117 0%, #161b22 50%, #1a2332 100%);
        border: 1px solid #21d4a0;
        border-radius: 12px;
        padding: 28px 36px;
        margin-bottom: 28px;
        position: relative;
        overflow: hidden;
    }
    .banner::before {
        content: '';
        position: absolute;
        top: -50%;  left: -50%;
        width: 200%; height: 200%;
        background: radial-gradient(circle at 30% 50%, rgba(33,212,160,0.08) 0%, transparent 60%);
        pointer-events: none;
    }
    .banner h1 {
        font-family: 'Sora', sans-serif;
        font-weight: 800;
        font-size: 2.2rem;
        color: #21d4a0;
        margin: 0 0 6px 0;
    }
    .banner p {
        color: #8b949e;
        margin: 0;
        font-size: 0.95rem;
    }

    /* ── Metric cards ── */
    .metric-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 20px;
        text-align: center;
        height: 100%;
    }
    .metric-card .value {
        font-family: 'JetBrains Mono', monospace;
        font-size: 2rem;
        font-weight: 700;
        color: #21d4a0;
    }
    .metric-card .label {
        font-size: 0.80rem;
        color: #8b949e;
        margin-top: 4px;
        text-transform: uppercase;
        letter-spacing: 0.08em;
    }

    /* ── Risk badge ── */
    .risk-badge {
        display: inline-block;
        padding: 6px 18px;
        border-radius: 20px;
        font-weight: 700;
        font-size: 0.85rem;
        letter-spacing: 0.1em;
        text-transform: uppercase;
    }
    .risk-CRITICAL { background:#3d0d0d; color:#ff6b6b; border:1px solid #ff6b6b; }
    .risk-HIGH     { background:#3d1e0d; color:#ff9f43; border:1px solid #ff9f43; }
    .risk-MEDIUM   { background:#3d320d; color:#ffd93d; border:1px solid #ffd93d; }
    .risk-LOW      { background:#0d2d3d; color:#74b9ff; border:1px solid #74b9ff; }
    .risk-SAFE     { background:#0d3d1e; color:#21d4a0; border:1px solid #21d4a0; }

    /* ── Section headers ── */
    .section-header {
        font-family: 'Sora', sans-serif;
        font-weight: 600;
        font-size: 1.1rem;
        color: #e6edf3;
        border-left: 3px solid #21d4a0;
        padding-left: 12px;
        margin: 24px 0 12px 0;
    }

    /* ── Permission pills ── */
    .perm-pill {
        display: inline-block;
        padding: 3px 10px;
        border-radius: 12px;
        font-size: 0.75rem;
        margin: 2px;
        font-family: 'JetBrains Mono', monospace;
    }
    .sev-CRITICAL { background:#3d0d0d; color:#ff6b6b; }
    .sev-HIGH     { background:#3d1e0d; color:#ff9f43; }
    .sev-MEDIUM   { background:#3d320d; color:#ffd93d; }
    .sev-LOW      { background:#0d2d3d; color:#74b9ff; }

    /* ── Warning box ── */
    .warn-box {
        background: #1c1208;
        border-left: 4px solid #ff9f43;
        border-radius: 6px;
        padding: 10px 14px;
        margin: 6px 0;
        font-size: 0.88rem;
        color: #e6edf3;
    }

    /* ── Disclaimer banner ── */
    .disclaimer {
        background: #0d1117;
        border: 1px dashed #30363d;
        border-radius: 8px;
        padding: 14px 18px;
        font-size: 0.80rem;
        color: #8b949e;
        margin-top: 24px;
    }

    /* ── Tabs ── */
    .stTabs [data-baseweb="tab-list"] { gap: 8px; }
    .stTabs [data-baseweb="tab"] {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 8px 8px 0 0;
        padding: 8px 18px;
        color: #8b949e;
    }
    .stTabs [aria-selected="true"] {
        background: #21d4a0 !important;
        color: #0d1117 !important;
        font-weight: 700 !important;
    }

    /* ── DataFrames ── */
    .dataframe { font-size: 0.82rem; }

    /* Hide Streamlit branding ── */
    footer { visibility: hidden; }
    #MainMenu { visibility: hidden; }
</style>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────────────
RISK_EMOJI = {
    "CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡",
    "LOW": "🔵", "SAFE": "🟢",
}

@st.cache_resource(show_spinner=False)
def load_model():
    with st.spinner("🤖 Loading ML model…"):
        return train_model()

def risk_color(level: str) -> str:
    return {
        "CRITICAL": "#ff6b6b", "HIGH": "#ff9f43",
        "MEDIUM": "#ffd93d",   "LOW":  "#74b9ff",
        "SAFE":   "#21d4a0",
    }.get(level, "#8b949e")


def gauge_chart(score: int, risk_level: str) -> go.Figure:
    color = risk_color(risk_level)
    fig = go.Figure(go.Indicator(
        mode="gauge+number",
        value=score,
        domain={"x": [0, 1], "y": [0, 1]},
        title={"text": "Risk Score", "font": {"size": 16, "color": "#8b949e", "family": "Sora"}},
        number={"font": {"size": 40, "color": color, "family": "JetBrains Mono"},
                "suffix": "/100"},
        gauge={
            "axis":  {"range": [0, 100], "tickcolor": "#8b949e",
                      "tickfont": {"color": "#8b949e", "size": 10}},
            "bar":   {"color": color, "thickness": 0.22},
            "bgcolor": "#161b22",
            "bordercolor": "#30363d",
            "steps": [
                {"range": [0,  10], "color": "#0d3d1e"},
                {"range": [10, 25], "color": "#0d2d3d"},
                {"range": [25, 45], "color": "#3d320d"},
                {"range": [45, 70], "color": "#3d1e0d"},
                {"range": [70,100], "color": "#3d0d0d"},
            ],
            "threshold": {
                "line": {"color": color, "width": 3},
                "thickness": 0.8,
                "value": score,
            },
        }
    ))
    fig.update_layout(
        paper_bgcolor="#0d1117",
        plot_bgcolor="#0d1117",
        height=260,
        margin=dict(t=40, b=10, l=20, r=20),
    )
    return fig


def permission_bar_chart(dangerous_perms: list) -> go.Figure:
    if not dangerous_perms:
        return None
    counts = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for p in dangerous_perms:
        counts[p["severity"]] = counts.get(p["severity"], 0) + 1
    colors_map = {
        "CRITICAL": "#ff6b6b", "HIGH": "#ff9f43",
        "MEDIUM": "#ffd93d",   "LOW":  "#74b9ff",
    }
    fig = go.Figure(go.Bar(
        x=list(counts.keys()),
        y=list(counts.values()),
        marker_color=[colors_map[k] for k in counts],
        text=list(counts.values()),
        textposition="outside",
        textfont={"color": "#e6edf3"},
    ))
    fig.update_layout(
        title={"text": "Dangerous Permissions by Severity",
               "font": {"color": "#e6edf3", "size": 13, "family": "Sora"}},
        paper_bgcolor="#161b22",
        plot_bgcolor="#161b22",
        xaxis={"color": "#8b949e", "gridcolor": "#21262d"},
        yaxis={"color": "#8b949e", "gridcolor": "#21262d"},
        height=260,
        margin=dict(t=40, b=10, l=20, r=20),
        showlegend=False,
    )
    return fig


def api_sunburst(suspicious_apis: list) -> go.Figure:
    if not suspicious_apis:
        return None
    sev_counts = {}
    for a in suspicious_apis:
        sev_counts[a["severity"]] = sev_counts.get(a["severity"], 0) + a["occurrences"]
    fig = go.Figure(go.Pie(
        labels=list(sev_counts.keys()),
        values=list(sev_counts.values()),
        hole=0.45,
        marker_colors=["#ff6b6b", "#ff9f43", "#ffd93d", "#74b9ff"],
        textinfo="label+percent",
        textfont={"color": "#e6edf3", "family": "Sora"},
    ))
    fig.update_layout(
        title={"text": "Suspicious API Occurrences",
               "font": {"color": "#e6edf3", "size": 13, "family": "Sora"}},
        paper_bgcolor="#161b22",
        plot_bgcolor="#161b22",
        legend={"font": {"color": "#e6edf3"}},
        height=260,
        margin=dict(t=40, b=10, l=20, r=20),
    )
    return fig


def confidence_bar(label: str, malware_prob: float, benign_prob: float) -> go.Figure:
    color = "#ff6b6b" if label == "Malware" else "#21d4a0"
    fig = go.Figure(go.Bar(
        x=["Benign", "Malware"],
        y=[benign_prob * 100, malware_prob * 100],
        marker_color=["#21d4a0", "#ff6b6b"],
        text=[f"{benign_prob*100:.1f}%", f"{malware_prob*100:.1f}%"],
        textposition="outside",
        textfont={"color": "#e6edf3"},
    ))
    fig.update_layout(
        title={"text": "ML Classification Confidence",
               "font": {"color": "#e6edf3", "size": 13, "family": "Sora"}},
        paper_bgcolor="#161b22",
        plot_bgcolor="#161b22",
        xaxis={"color": "#8b949e"},
        yaxis={"color": "#8b949e", "range": [0, 110], "ticksuffix": "%"},
        height=260,
        margin=dict(t=40, b=10, l=20, r=20),
        showlegend=False,
    )
    return fig


# ─────────────────────────────────────────────────────────────────────────────
# Sidebar
# ─────────────────────────────────────────────────────────────────────────────
with st.sidebar:
    st.markdown("## 🛡️ APK Analyzer")
    st.markdown("---")
    st.markdown("### About")
    st.markdown("""
This tool performs **static malware analysis** on Android APK files:

- 📋 Manifest & metadata extraction
- 🔐 Permission risk assessment
- 🔍 Suspicious API detection
- 🌐 Network indicator extraction
- 🤖 ML-based classification
- 📄 PDF report generation
    """)
    st.markdown("---")
    st.markdown("### ⚠️ Disclaimer")
    st.markdown("""
For **educational & research purposes only**.
Do not use to analyse malware in production environments without proper sandboxing.
    """)
    st.markdown("---")
    st.markdown("### 📚 References")
    st.markdown("""
- [Drebin Dataset](https://drebin.mlsec.org/)
- [AndroZoo](https://androzoo.uni.lu/)
- [Androguard Docs](https://androguard.readthedocs.io/)
    """)
    st.markdown("---")
    retrain = st.button("🔄 Retrain ML Model", use_container_width=True)


# ─────────────────────────────────────────────────────────────────────────────
# Banner
# ─────────────────────────────────────────────────────────────────────────────
st.markdown("""
<div class="banner">
  <h1>🛡️ Android APK Malware Analyzer</h1>
  <p>Reverse Engineering & Static Analysis Platform · Educational & Research Use Only</p>
</div>
""", unsafe_allow_html=True)


# ─────────────────────────────────────────────────────────────────────────────
# Load ML model
# ─────────────────────────────────────────────────────────────────────────────
if retrain:
    with st.spinner("Retraining model…"):
        ml_model, ml_metrics = train_model(force_retrain=True)
    st.success("✅ Model retrained successfully!")
else:
    ml_model, ml_metrics = load_model()


# ─────────────────────────────────────────────────────────────────────────────
# File uploader
# ─────────────────────────────────────────────────────────────────────────────
uploaded = st.file_uploader(
    "Upload an Android APK file for analysis",
    type=["apk"],
    help="Maximum recommended size: 50 MB. Large APKs may take longer to analyse.",
)

if uploaded is None:
    # Welcome / instructions
    col1, col2, col3 = st.columns(3)
    with col1:
        st.markdown("""
<div class="metric-card">
  <div class="value">50+</div>
  <div class="label">Permission Checks</div>
</div>""", unsafe_allow_html=True)
    with col2:
        st.markdown("""
<div class="metric-card">
  <div class="value">25+</div>
  <div class="label">API Patterns</div>
</div>""", unsafe_allow_html=True)
    with col3:
        st.markdown("""
<div class="metric-card">
  <div class="value">ML</div>
  <div class="label">RF Classifier</div>
</div>""", unsafe_allow_html=True)

    st.markdown("""
<div class="disclaimer">
  📌 <strong>How to use:</strong> Upload any Android APK file using the uploader above.
  The tool will extract metadata, analyse permissions and API calls, detect hardcoded
  network indicators, compute a risk score, and run a machine-learning classifier — all
  locally with no data sent to external servers.
</div>
""", unsafe_allow_html=True)
    st.stop()


# ─────────────────────────────────────────────────────────────────────────────
# Analysis pipeline
# ─────────────────────────────────────────────────────────────────────────────
with tempfile.NamedTemporaryFile(suffix=".apk", delete=False) as tmp:
    tmp.write(uploaded.read())
    tmp_path = tmp.name

progress = st.progress(0, text="Initialising analysis…")

try:
    progress.progress(10, "📦 Reading APK structure…")
    time.sleep(0.3)

    analyzer = APKAnalyzer(tmp_path)

    progress.progress(30, "🔍 Extracting manifest & components…")
    time.sleep(0.3)

    analysis = analyzer.analyze()

    progress.progress(60, "⚙️  Running static analysis…")
    time.sleep(0.3)

    # ML prediction
    ml_label, ml_malware_prob, ml_benign_prob = predict(
        ml_model, analysis["ml_features"]
    )

    progress.progress(85, "🤖 Running ML classifier…")
    time.sleep(0.2)

    # Generate PDF
    pdf_bytes = generate_pdf_report(analysis, ml_label, ml_malware_prob)

    progress.progress(100, "✅ Analysis complete!")
    time.sleep(0.4)
    progress.empty()

except Exception as e:
    progress.empty()
    st.error(f"❌ Analysis failed: {e}")
    st.exception(e)
    os.unlink(tmp_path)
    st.stop()
finally:
    try:
        os.unlink(tmp_path)
    except Exception:
        pass


# ─────────────────────────────────────────────────────────────────────────────
# TOP KPI ROW
# ─────────────────────────────────────────────────────────────────────────────
rl = analysis["risk_level"]
rs = analysis["risk_score"]

c1, c2, c3, c4, c5 = st.columns(5)
with c1:
    st.markdown(f"""
<div class="metric-card">
  <div class="value">{rs}</div>
  <div class="label">Risk Score / 100</div>
</div>""", unsafe_allow_html=True)
with c2:
    st.markdown(f"""
<div class="metric-card">
  <div class="value" style="font-size:1.4rem;color:{risk_color(rl)}">{RISK_EMOJI[rl]} {rl}</div>
  <div class="label">Risk Level</div>
</div>""", unsafe_allow_html=True)
with c3:
    st.markdown(f"""
<div class="metric-card">
  <div class="value">{len(analysis['dangerous_permissions'])}</div>
  <div class="label">Dangerous Perms</div>
</div>""", unsafe_allow_html=True)
with c4:
    st.markdown(f"""
<div class="metric-card">
  <div class="value">{len(analysis['suspicious_apis'])}</div>
  <div class="label">Suspicious APIs</div>
</div>""", unsafe_allow_html=True)
with c5:
    ml_color = "#ff6b6b" if ml_label == "Malware" else "#21d4a0"
    st.markdown(f"""
<div class="metric-card">
  <div class="value" style="color:{ml_color};font-size:1.3rem">{'🦠 ' if ml_label=='Malware' else '✅ '}{ml_label}</div>
  <div class="label">ML Prediction ({ml_malware_prob*100:.0f}% conf.)</div>
</div>""", unsafe_allow_html=True)

st.markdown("<br>", unsafe_allow_html=True)

# ─────────────────────────────────────────────────────────────────────────────
# DOWNLOAD BUTTON
# ─────────────────────────────────────────────────────────────────────────────
st.download_button(
    label="📄 Download PDF Report",
    data=pdf_bytes,
    file_name=f"apk_report_{datetime.datetime.now().strftime('%Y%m%d_%H%M%S')}.pdf",
    mime="application/pdf",
    use_container_width=False,
)

st.markdown("---")

# ─────────────────────────────────────────────────────────────────────────────
# MAIN TABS
# ─────────────────────────────────────────────────────────────────────────────
tab1, tab2, tab3, tab4, tab5 = st.tabs([
    "📋 APK Details",
    "🔐 Security Analysis",
    "🤖 ML Prediction",
    "📊 Charts",
    "🎓 Model Metrics",
])


# ══════════════════════════════════════════════════════════════════════════════
# TAB 1 — APK Details
# ══════════════════════════════════════════════════════════════════════════════
with tab1:
    col_l, col_r = st.columns([1, 1])

    with col_l:
        st.markdown('<div class="section-header">📦 Package Information</div>', unsafe_allow_html=True)
        meta_df = pd.DataFrame([
            {"Field": "Package Name",    "Value": analysis["package_name"]},
            {"Field": "Version Name",    "Value": analysis["version_name"]},
            {"Field": "Version Code",    "Value": analysis["version_code"]},
            {"Field": "Min SDK",         "Value": analysis["min_sdk"]},
            {"Field": "Target SDK",      "Value": analysis["target_sdk"]},
            {"Field": "File Size",       "Value": f"{analysis['file_size_kb']} KB"},
            {"Field": "MD5",             "Value": analysis["md5"]},
            {"Field": "SHA-256",         "Value": analysis["sha256"][:32] + "…"},
            {"Field": "Engine",          "Value": "Androguard" if analysis["androguard_used"] else "Fallback (zip)"},
        ])
        st.dataframe(meta_df, use_container_width=True, hide_index=True)

    with col_r:
        st.markdown('<div class="section-header">⚙️  Component Summary</div>', unsafe_allow_html=True)
        comp_df = pd.DataFrame([
            {"Component": "Permissions", "Count": len(analysis["permissions"])},
            {"Component": "Activities",  "Count": len(analysis["activities"])},
            {"Component": "Services",    "Count": len(analysis["services"])},
            {"Component": "Receivers",   "Count": len(analysis["receivers"])},
            {"Component": "Providers",   "Count": len(analysis["providers"])},
        ])
        st.dataframe(comp_df, use_container_width=True, hide_index=True)

    st.markdown('<div class="section-header">🔑 All Declared Permissions</div>', unsafe_allow_html=True)
    perms = analysis["permissions"]
    if perms:
        # Colour dangerous ones
        dangerous_set = {p["permission"] for p in analysis["dangerous_permissions"]}
        perm_rows = []
        for p in perms:
            sev_info = next((x for x in analysis["dangerous_permissions"] if x["permission"] == p), None)
            perm_rows.append({
                "Permission":   p,
                "Dangerous":    "⚠️  Yes" if p in dangerous_set else "✅ No",
                "Severity":     sev_info["severity"] if sev_info else "—",
                "Description":  sev_info["description"] if sev_info else "—",
            })
        st.dataframe(pd.DataFrame(perm_rows), use_container_width=True, hide_index=True)
    else:
        st.info("No permissions declared.")

    # Activities / Services / Receivers
    with st.expander("📌 Activities", expanded=False):
        if analysis["activities"]:
            st.code("\n".join(analysis["activities"]))
        else:
            st.write("None detected.")

    with st.expander("⚙️  Services", expanded=False):
        if analysis["services"]:
            st.code("\n".join(analysis["services"]))
        else:
            st.write("None detected.")

    with st.expander("📡 Broadcast Receivers", expanded=False):
        if analysis["receivers"]:
            st.code("\n".join(analysis["receivers"]))
        else:
            st.write("None detected.")


# ══════════════════════════════════════════════════════════════════════════════
# TAB 2 — Security Analysis
# ══════════════════════════════════════════════════════════════════════════════
with tab2:
    # Security warnings
    st.markdown('<div class="section-header">🚨 Security Warnings</div>', unsafe_allow_html=True)
    warnings = analysis["warnings"]
    if warnings:
        for w in warnings:
            st.markdown(f'<div class="warn-box">{w}</div>', unsafe_allow_html=True)
    else:
        st.success("✅ No critical security warnings detected.")

    st.markdown("<br>", unsafe_allow_html=True)

    # Dangerous permissions table
    st.markdown('<div class="section-header">🔐 Dangerous Permissions</div>', unsafe_allow_html=True)
    dp = analysis["dangerous_permissions"]
    if dp:
        dp_df = pd.DataFrame([{
            "Permission":  p["permission"].replace("android.permission.", ""),
            "Severity":    p["severity"],
            "Description": p["description"],
        } for p in dp])
        st.dataframe(dp_df, use_container_width=True, hide_index=True)
    else:
        st.success("✅ No dangerous permissions found.")

    st.markdown('<div class="section-header">🔍 Suspicious API Calls</div>', unsafe_allow_html=True)
    sa = analysis["suspicious_apis"]
    if sa:
        sa_df = pd.DataFrame([{
            "Pattern":     a["pattern"],
            "Severity":    a["severity"],
            "Occurrences": a["occurrences"],
            "Description": a["description"],
        } for a in sa])
        st.dataframe(sa_df, use_container_width=True, hide_index=True)
    else:
        st.success("✅ No suspicious API patterns detected.")

    st.markdown('<div class="section-header">🌐 Hardcoded Network Indicators</div>', unsafe_allow_html=True)
    col_u, col_i = st.columns(2)
    with col_u:
        st.markdown(f"**URLs found:** {len(analysis['urls'])}")
        if analysis["urls"]:
            url_df = pd.DataFrame({"URL": analysis["urls"][:30]})
            st.dataframe(url_df, use_container_width=True, hide_index=True)
        else:
            st.info("No hardcoded URLs detected.")
    with col_i:
        st.markdown(f"**Public IPs found:** {len(analysis['ip_addresses'])}")
        if analysis["ip_addresses"]:
            ip_df = pd.DataFrame({"IP Address": analysis["ip_addresses"]})
            st.dataframe(ip_df, use_container_width=True, hide_index=True)
        else:
            st.info("No public IP addresses detected.")


# ══════════════════════════════════════════════════════════════════════════════
# TAB 3 — ML Prediction
# ══════════════════════════════════════════════════════════════════════════════
with tab3:
    ml_color = "#ff6b6b" if ml_label == "Malware" else "#21d4a0"
    icon     = "🦠" if ml_label == "Malware" else "✅"

    st.markdown(f"""
<div style="background:#161b22;border:2px solid {ml_color};border-radius:12px;
            padding:28px;text-align:center;margin-bottom:24px">
  <div style="font-size:3rem">{icon}</div>
  <div style="font-family:'Sora',sans-serif;font-size:2rem;font-weight:800;color:{ml_color}">
    {ml_label.upper()}
  </div>
  <div style="color:#8b949e;margin-top:8px;font-size:0.9rem">
    Malware probability: <strong style="color:{ml_color}">{ml_malware_prob*100:.1f}%</strong> &nbsp;|&nbsp;
    Benign probability: <strong style="color:#21d4a0">{ml_benign_prob*100:.1f}%</strong>
  </div>
</div>
""", unsafe_allow_html=True)

    col_feat, col_info = st.columns([1, 1])

    with col_feat:
        st.markdown('<div class="section-header">📊 Feature Vector Used</div>', unsafe_allow_html=True)
        feat_df = pd.DataFrame([
            {"Feature": k, "Value": v}
            for k, v in analysis["ml_features"].items()
        ])
        st.dataframe(feat_df, use_container_width=True, hide_index=True, height=400)

    with col_info:
        st.markdown('<div class="section-header">ℹ️  About the Model</div>', unsafe_allow_html=True)
        st.markdown(f"""
**Algorithm:** Random Forest Classifier  
**Features:** {len(FEATURE_COLUMNS)} APK-derived features  
**Training samples:** {ml_metrics.get('train_samples', '—')}  
**Test accuracy:** {ml_metrics.get('accuracy', 0)*100:.1f}%  
**F1 Score:** {ml_metrics.get('f1_score', 0)*100:.1f}%  
**ROC-AUC:** {ml_metrics.get('roc_auc', 0)*100:.1f}%  
**CV F1 (5-fold):** {ml_metrics.get('cv_f1_mean', 0)*100:.1f}% ± {ml_metrics.get('cv_f1_std', 0)*100:.1f}%

**Top predictive features:**
""")
        top_feat = ml_metrics.get("top_features", [])
        if top_feat:
            for fname, fimp in top_feat[:8]:
                bar_width = int(fimp * 400)
                st.markdown(
                    f"<div style='margin:3px 0;font-size:0.8rem;color:#c9d1d9'>"
                    f"{fname[:35]:<35} "
                    f"<span style='display:inline-block;width:{bar_width}px;"
                    f"height:8px;background:#21d4a0;border-radius:4px;margin-left:6px'></span>"
                    f" <span style='color:#8b949e'>{fimp:.3f}</span></div>",
                    unsafe_allow_html=True
                )

    st.markdown("""
<div class="disclaimer">
⚠️  <strong>Note:</strong> The ML model is trained on a synthetic dataset that approximates 
real-world APK feature distributions. For production use, replace 
<code>dataset/apk_dataset.csv</code> with a labelled real-world dataset such as 
<a href="https://drebin.mlsec.org/" style="color:#21d4a0">Drebin</a> or 
<a href="https://androzoo.uni.lu/" style="color:#21d4a0">AndroZoo</a>.
</div>
""", unsafe_allow_html=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 4 — Charts
# ══════════════════════════════════════════════════════════════════════════════
with tab4:
    row1_c1, row1_c2 = st.columns(2)

    with row1_c1:
        st.plotly_chart(gauge_chart(rs, rl), use_container_width=True)

    with row1_c2:
        conf_fig = confidence_bar(ml_label, ml_malware_prob, ml_benign_prob)
        st.plotly_chart(conf_fig, use_container_width=True)

    row2_c1, row2_c2 = st.columns(2)

    with row2_c1:
        perm_fig = permission_bar_chart(analysis["dangerous_permissions"])
        if perm_fig:
            st.plotly_chart(perm_fig, use_container_width=True)
        else:
            st.info("No dangerous permissions to chart.")

    with row2_c2:
        api_fig = api_sunburst(analysis["suspicious_apis"])
        if api_fig:
            st.plotly_chart(api_fig, use_container_width=True)
        else:
            st.info("No suspicious APIs to chart.")

    # Feature importance bar
    top_feat = ml_metrics.get("top_features", [])
    if top_feat:
        feat_names  = [f[0] for f in top_feat]
        feat_scores = [f[1] for f in top_feat]
        fi_fig = go.Figure(go.Bar(
            x=feat_scores,
            y=feat_names,
            orientation="h",
            marker_color="#21d4a0",
            text=[f"{v:.3f}" for v in feat_scores],
            textposition="outside",
            textfont={"color": "#e6edf3"},
        ))
        fi_fig.update_layout(
            title={"text": "Top ML Feature Importances",
                   "font": {"color": "#e6edf3", "size": 13, "family": "Sora"}},
            paper_bgcolor="#161b22",
            plot_bgcolor="#161b22",
            xaxis={"color": "#8b949e", "gridcolor": "#21262d"},
            yaxis={"color": "#8b949e", "autorange": "reversed"},
            height=380,
            margin=dict(t=40, b=10, l=10, r=80),
        )
        st.plotly_chart(fi_fig, use_container_width=True)


# ══════════════════════════════════════════════════════════════════════════════
# TAB 5 — Model Metrics
# ══════════════════════════════════════════════════════════════════════════════
with tab5:
    st.markdown('<div class="section-header">📈 Model Performance Metrics</div>', unsafe_allow_html=True)

    m_col1, m_col2, m_col3, m_col4 = st.columns(4)
    metrics_display = [
        ("Accuracy",  f"{ml_metrics.get('accuracy', 0)*100:.1f}%"),
        ("Precision", f"{ml_metrics.get('precision', 0)*100:.1f}%"),
        ("Recall",    f"{ml_metrics.get('recall', 0)*100:.1f}%"),
        ("F1 Score",  f"{ml_metrics.get('f1_score', 0)*100:.1f}%"),
    ]
    for col, (label, value) in zip([m_col1, m_col2, m_col3, m_col4], metrics_display):
        with col:
            st.markdown(f"""
<div class="metric-card">
  <div class="value" style="font-size:1.8rem">{value}</div>
  <div class="label">{label}</div>
</div>""", unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    col_cm, col_extra = st.columns(2)

    with col_cm:
        st.markdown('<div class="section-header">Confusion Matrix</div>', unsafe_allow_html=True)
        cm_data = ml_metrics.get("confusion_matrix", [[0, 0], [0, 0]])
        cm_fig = go.Figure(go.Heatmap(
            z=cm_data,
            x=["Predicted Benign", "Predicted Malware"],
            y=["Actual Benign",    "Actual Malware"],
            colorscale=[[0, "#0d1117"], [1, "#21d4a0"]],
            text=cm_data,
            texttemplate="%{text}",
            textfont={"size": 18, "color": "#e6edf3"},
            showscale=False,
        ))
        cm_fig.update_layout(
            paper_bgcolor="#161b22",
            plot_bgcolor="#161b22",
            xaxis={"color": "#8b949e"},
            yaxis={"color": "#8b949e"},
            height=280,
            margin=dict(t=20, b=10, l=10, r=10),
        )
        st.plotly_chart(cm_fig, use_container_width=True)

    with col_extra:
        st.markdown('<div class="section-header">Additional Metrics</div>', unsafe_allow_html=True)
        extra_df = pd.DataFrame([
            {"Metric": "ROC-AUC",             "Value": f"{ml_metrics.get('roc_auc', 0)*100:.1f}%"},
            {"Metric": "CV F1 (5-fold mean)", "Value": f"{ml_metrics.get('cv_f1_mean', 0)*100:.1f}%"},
            {"Metric": "CV F1 (std)",         "Value": f"±{ml_metrics.get('cv_f1_std', 0)*100:.1f}%"},
            {"Metric": "Train samples",       "Value": str(ml_metrics.get("train_samples", "—"))},
            {"Metric": "Test samples",        "Value": str(ml_metrics.get("test_samples",  "—"))},
        ])
        st.dataframe(extra_df, use_container_width=True, hide_index=True)

        st.markdown("""
<div class="disclaimer">
The model is trained on synthetic data. Real-world performance will vary.
Replace <code>dataset/apk_dataset.csv</code> with a real dataset for production use.
</div>""", unsafe_allow_html=True)
