"""Streamlit web dashboard for the Ethical Hacking Tool."""

import json
import base64
from datetime import datetime
from pathlib import Path
from typing import List

import streamlit as st

from ethical_hacking_tool.core import (
    Config, EthicalScanner, Finding, CVSSCalculator,
)

st.set_page_config(
    page_title="Ethical Hacking Tool",
    page_icon="🔒",
    layout="wide",
    initial_sidebar_state="expanded",
)

# Custom CSS
st.markdown("""
<style>
    .main-header { font-size: 2.5rem; font-weight: 700; margin-bottom: 0.5rem; }
    .sub-header { color: #8b949e; font-size: 1.1rem; margin-bottom: 2rem; }
    .stAlert { border-radius: 8px; }
    .finding-card {
        background: #161b22;
        border: 1px solid #30363d;
        border-radius: 10px;
        padding: 1rem;
        margin-bottom: 0.75rem;
    }
    .severity-critical { color: #f85149; font-weight: 600; }
    .severity-high { color: #f0883e; font-weight: 600; }
    .severity-medium { color: #d29922; font-weight: 600; }
    .severity-low { color: #58a6ff; font-weight: 600; }
    .severity-info { color: #8b949e; font-weight: 600; }
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def get_scanner(config: Config) -> EthicalScanner:
    return EthicalScanner(config)


def severity_color(sev: str) -> str:
    return {
        "CRITICAL": "#f85149",
        "HIGH": "#f0883e",
        "MEDIUM": "#d29922",
        "LOW": "#58a6ff",
        "INFO": "#8b949e",
    }.get(sev, "#8b949e")


def get_download_link(file_path: str, label: str) -> str:
    with open(file_path, "rb") as f:
        data = f.read()
    b64 = base64.b64encode(data).decode()
    ext = Path(file_path).suffix
    mime = "application/octet-stream"
    if ext == ".json": mime = "application/json"
    elif ext == ".md": mime = "text/markdown"
    elif ext == ".html": mime = "text/html"
    return f'<a href="data:{mime};base64,{b64}" download="{Path(file_path).name}">{label}</a>'


# ============================================================================
# SIDEBAR - CONFIGURATION
# ============================================================================

with st.sidebar:
    st.markdown("### ⚙️ Engagement Config")

    engagement_id = st.text_input(
        "Engagement ID",
        value=f"PT-{datetime.utcnow().strftime('%Y%m%d')}-001",
        help="Unique identifier for this penetration test engagement",
    )

    st.markdown("---")
    st.markdown("**Authorized Targets**")
    st.caption("One per line. IPs, CIDR ranges, or domains.")
    targets_input = st.text_area(
        "Scope",
        value="127.0.0.1\nlocalhost",
        height=120,
        help="Only these targets will be scanned. Everything else is blocked.",
    )

    st.markdown("---")
    st.markdown("**Scan Settings**")
    rate_limit = st.slider("Rate Limit (seconds)", 0.1, 5.0, 0.5, 0.1)
    timeout = st.slider("Timeout (seconds)", 1, 30, 5, 1)
    wordlist_size = st.selectbox("Wordlist Size", ["small", "medium", "large"], index=0)

    st.markdown("---")
    st.markdown("**⚠️ Legal Notice**")
    st.warning(
        "Only scan systems you have explicit written authorization to test. "
        "Unauthorized scanning violates computer fraud laws."
    )


# Parse targets
targets = [t.strip() for t in targets_input.split("\n") if t.strip()]

config = Config(
    AUTHORIZED_TARGETS=targets,
    ENGAGEMENT_ID=engagement_id,
    RATE_LIMIT_DELAY=rate_limit,
    TIMEOUT=timeout,
    WORDLIST_SIZE=wordlist_size,
)

# ============================================================================
# MAIN HEADER
# ============================================================================

st.markdown('<div class="main-header">🔒 Ethical Hacking Tool</div>', unsafe_allow_html=True)
st.markdown('<div class="sub-header">Authorized Penetration Testing Dashboard</div>', unsafe_allow_html=True)

# Initialize session state
if "findings" not in st.session_state:
    st.session_state.findings: List[Finding] = []
if "scanning" not in st.session_state:
    st.session_state.scanning = False
if "last_reports" not in st.session_state:
    st.session_state.last_reports = {}

# ============================================================================
# TABS
# ============================================================================

tab_scan, tab_results, tab_reports, tab_audit = st.tabs([
    "🚀 Scan", "📊 Results", "📄 Reports", "📋 Audit Log"
])

# ============================================================================
# TAB 1: SCAN
# ============================================================================

with tab_scan:
    col1, col2 = st.columns(2)

    with col1:
        st.markdown("#### 🌐 Network Scan")
        net_target = st.text_input("Target IP/Host", value="127.0.0.1", key="net_target")
        net_ports = st.text_input("Ports", value="1-1000", key="net_ports")
        if st.button("▶️ Run Network Scan", use_container_width=True, disabled=st.session_state.scanning):
            st.session_state.scanning = True
            with st.spinner("Scanning network..."):
                scanner = get_scanner(config)
                findings = scanner.run_network_scan(net_target, net_ports)
                st.session_state.findings.extend(findings)
            st.session_state.scanning = False
            st.success(f"Network scan complete! {len(findings)} findings.")
            st.rerun()

        st.markdown("#### 🌍 Web Scan")
        web_url = st.text_input("Target URL", value="http://127.0.0.1:8080", key="web_url")
        if st.button("▶️ Run Web Scan", use_container_width=True, disabled=st.session_state.scanning):
            st.session_state.scanning = True
            with st.spinner("Scanning web application..."):
                scanner = get_scanner(config)
                findings = scanner.run_web_scan(web_url)
                st.session_state.findings.extend(findings)
            st.session_state.scanning = False
            st.success(f"Web scan complete! {len(findings)} findings.")
            st.rerun()

    with col2:
        st.markdown("#### 🔍 Subdomain Enumeration")
        sub_domain = st.text_input("Root Domain", value="example.com", key="sub_domain")
        if st.button("▶️ Enumerate Subdomains", use_container_width=True, disabled=st.session_state.scanning):
            st.session_state.scanning = True
            with st.spinner("Enumerating subdomains..."):
                scanner = get_scanner(config)
                findings = scanner.run_subdomain_enum(sub_domain)
                st.session_state.findings.extend(findings)
            st.session_state.scanning = False
            st.success(f"Enumeration complete! {len(findings)} subdomains found.")
            st.rerun()

        st.markdown("#### 🔌 API Fuzzing")
        api_url = st.text_input("Base URL", value="http://127.0.0.1:8080", key="api_url")
        if st.button("▶️ Fuzz API Endpoints", use_container_width=True, disabled=st.session_state.scanning):
            st.session_state.scanning = True
            with st.spinner("Fuzzing API endpoints..."):
                scanner = get_scanner(config)
                findings = scanner.run_api_fuzz(api_url)
                st.session_state.findings.extend(findings)
            st.session_state.scanning = False
            st.success(f"API fuzzing complete! {len(findings)} endpoints found.")
            st.rerun()

    st.markdown("---")
    if st.button("🗑️ Clear All Findings", use_container_width=True):
        st.session_state.findings = []
        st.session_state.last_reports = {}
        st.rerun()

# ============================================================================
# TAB 2: RESULTS
# ============================================================================

with tab_results:
    findings = st.session_state.findings

    if not findings:
        st.info("No findings yet. Run a scan from the **Scan** tab.")
    else:
        # Stats
        stats = {
            "CRITICAL": sum(1 for f in findings if f.severity == "CRITICAL"),
            "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in findings if f.severity == "LOW"),
            "INFO": sum(1 for f in findings if f.severity == "INFO"),
        }

        cols = st.columns(5)
        for i, (sev, count) in enumerate(stats.items()):
            with cols[i]:
                st.metric(
                    label=f"**{sev}**",
                    value=count,
                    delta=None,
                )

        # Severity distribution chart
        import pandas as pd
        df_stats = pd.DataFrame({
            "Severity": list(stats.keys()),
            "Count": list(stats.values()),
        })
        st.bar_chart(df_stats.set_index("Severity"), use_container_width=True)

        # Filter
        st.markdown("---")
        filter_sev = st.multiselect(
            "Filter by Severity",
            options=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
            default=["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"],
        )
        filter_cat = st.multiselect(
            "Filter by Category",
            options=list(set(f.category for f in findings)),
            default=list(set(f.category for f in findings)),
        )

        filtered = [f for f in findings if f.severity in filter_sev and f.category in filter_cat]

        st.markdown(f"**Showing {len(filtered)} of {len(findings)} findings**")

        for finding in filtered:
            color = severity_color(finding.severity)
            with st.container():
                st.markdown(f"""
                <div class="finding-card">
                    <div style="display:flex; justify-content:space-between; align-items:center; margin-bottom:0.5rem;">
                        <span style="color:{color}; font-weight:600;">{finding.severity}</span>
                        <span style="color:#8b949e; font-size:0.85rem;">{finding.category.upper()}</span>
                    </div>
                    <div style="font-weight:600; margin-bottom:0.5rem;">{finding.title}</div>
                    <div style="color:#8b949e; font-size:0.9rem; margin-bottom:0.5rem;">
                        🎯 <code>{finding.target}</code>{f" :{finding.port}" if finding.port else ""}
                    </div>
                    <div style="margin-bottom:0.5rem;">{finding.description}</div>
                    <div style="background:#0d1117; padding:0.5rem; border-radius:6px; font-family:monospace; font-size:0.85rem; margin-bottom:0.5rem;">
                        {finding.evidence}
                    </div>
                    <div style="border-left:3px solid {color}; padding-left:0.75rem; color:#8b949e;">
                        💡 {finding.remediation}
                    </div>
                    {f'<div style="margin-top:0.5rem; font-size:0.85rem; color:#8b949e;">CVSS: <b>{finding.cvss_score}</b> {finding.cvss_vector or ""}</div>' if finding.cvss_score else ""}
                </div>
                """, unsafe_allow_html=True)

# ============================================================================
# TAB 3: REPORTS
# ============================================================================

with tab_reports:
    findings = st.session_state.findings

    if not findings:
        st.info("No findings to report. Run a scan first.")
    else:
        st.markdown("#### Generate Reports")

        report_target = st.text_input("Report Target Label", value="scan-summary")

        col1, col2, col3 = st.columns(3)

        with col1:
            if st.button("📄 Generate Markdown", use_container_width=True):
                scanner = get_scanner(config)
                scanner.all_findings = findings
                md_path = scanner.reporter.generate_markdown(findings, report_target)
                st.session_state.last_reports["markdown"] = md_path
                st.success("Markdown report generated!")

        with col2:
            if st.button("📄 Generate JSON", use_container_width=True):
                scanner = get_scanner(config)
                scanner.all_findings = findings
                json_path = scanner.reporter.generate_json(findings, report_target)
                st.session_state.last_reports["json"] = json_path
                st.success("JSON report generated!")

        with col3:
            if st.button("🌐 Generate HTML", use_container_width=True):
                scanner = get_scanner(config)
                scanner.all_findings = findings
                html_path = scanner.generate_html_report(
                    report_target,
                    scan_metadata={
                        "engagement_id": engagement_id,
                        "generated_by": "Ethical Hacking Tool",
                        "total_findings": len(findings),
                    }
                )
                st.session_state.last_reports["html"] = html_path
                st.success("HTML report generated!")

        if st.session_state.last_reports:
            st.markdown("---")
            st.markdown("#### 📥 Downloads")
            for fmt, path in st.session_state.last_reports.items():
                if path and Path(path).exists():
                    st.markdown(
                        get_download_link(path, f"Download {fmt.upper()} Report"),
                        unsafe_allow_html=True,
                    )

# ============================================================================
# TAB 4: AUDIT LOG
# ============================================================================

with tab_audit:
    audit_path = Path(f"reports/audit_{engagement_id}.log")
    if audit_path.exists():
        with open(audit_path, "r") as f:
            logs = f.read()
        st.text_area("Audit Log", value=logs, height=500, disabled=True)
        st.download_button(
            "📥 Download Audit Log",
            data=logs,
            file_name=f"audit_{engagement_id}.log",
            mime="text/plain",
        )
    else:
        st.info("No audit log found. Run a scan to generate one.")
