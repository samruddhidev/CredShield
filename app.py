"""CredShield's local-only Streamlit dashboard."""

from pathlib import Path

import streamlit as st

from scanner.file_scanner import FileResult, scan_path
from scanner.reporter import (
    file_summary_records,
    finding_guidance,
    finding_records,
    format_report,
    records_to_csv,
    records_to_json,
)
from scanner.upload_scanner import scan_pasted_code, scan_uploaded_files


st.set_page_config(page_title="CredShield | Secret Scanner", layout="wide")

UPLOAD_TYPES = [
    "py", "pyw", "js", "jsx", "mjs", "cjs", "ts", "tsx", "java", "kt", "html", "htm",
    "css", "scss", "json", "jsonc", "yaml", "yml", "toml", "txt", "env", "ini", "cfg",
    "conf", "properties", "sh", "bash", "go", "rb", "php", "sql", "xml", "c", "h",
    "cpp", "hpp", "rs", "swift",
]

st.markdown(
    """
    <style>
    :root {
        --cs-bg: #0a111b; --cs-panel: #111b28; --cs-border: #26374a;
        --cs-text: #e8eef5; --cs-muted: #93a4b8; --cs-blue: #6daeff;
        --cs-cyan: #58d6e5; --cs-high: #ef7d87; --cs-medium: #e8bd69; --cs-low: #71d2bb;
    }
    html, body, [class*="css"] { font-family: Inter, ui-sans-serif, system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; }
    *, *::before, *::after { box-sizing: border-box; }
    .stApp { background: radial-gradient(ellipse at 78% -10%, #18304a 0%, var(--cs-bg) 43%); color: var(--cs-text); overflow-x: clip; }
    [data-testid="stSidebar"] { background: #0c1420; border-right: 1px solid var(--cs-border); }
    .block-container { width: 100%; max-width: 1500px; min-width: 0; padding: 3rem clamp(1rem, 2.4vw, 2.25rem) 3rem; }
    [data-testid="stVerticalBlockBorderWrapper"] { width: 100%; max-width: 100%; min-width: 0; }
    [data-testid="stHorizontalBlock"] { width: 100%; max-width: 100%; min-width: 0; gap: 1rem; }
    [data-testid="column"] { min-width: 0 !important; }
    [data-testid="stTextInput"], [data-testid="stTextInput"] > div, [data-testid="stButton"] { width: 100%; min-width: 0; }
    [data-testid="stTextInput"] input { width: 100%; min-width: 0; }
    h1, h2, h3 { color: var(--cs-text); letter-spacing: -0.025em; }
    .cs-header { display: flex; align-items: center; gap: 1rem; padding: .25rem 0 1.35rem; }
    .cs-shield { width: 52px; height: 58px; flex: 0 0 auto; }
    .cs-brand { font-size: 2.1rem; line-height: 1.05; font-weight: 750; letter-spacing: -.045em; color: var(--cs-text); }
    .cs-tagline { margin-top: .38rem; color: #aab9c9; font-size: 1rem; }
    .cs-local { margin-left: auto; border: 1px solid #31556b; color: #91d8e5; background: #102532;
                border-radius: 999px; padding: .42rem .75rem; font-size: .72rem; font-weight: 700;
                letter-spacing: .09em; white-space: nowrap; }
    .cs-kicker { color: var(--cs-cyan); font-size: .73rem; font-weight: 700;
                 letter-spacing: .13em; text-transform: uppercase; margin-bottom: .25rem; }
    div[data-testid="stVerticalBlockBorderWrapper"] { background: rgba(17, 27, 40, .88); border-color: var(--cs-border); }
    .cs-metric { height: 100%; min-height: 108px; padding: 1rem 1.05rem; border-radius: 13px;
                 background: linear-gradient(145deg, #142132, #101925); border: 1px solid var(--cs-border);
                 border-top: 2px solid var(--accent); }
    .cs-metric-label { color: var(--cs-muted); font-size: .79rem; font-weight: 600; }
    .cs-metric-value { color: var(--cs-text); margin-top: .62rem; font-size: 1.9rem; font-weight: 730; line-height: 1; }
    .cs-risk { display: inline-block; border-radius: 999px; padding: .28rem .58rem; font-size: .69rem;
               font-weight: 750; letter-spacing: .09em; }
    .cs-risk-high { color: #ffb3b8; background: #3b2029; border: 1px solid #75414b; }
    .cs-risk-medium { color: #f2d291; background: #362d1c; border: 1px solid #6d5830; }
    .cs-risk-low { color: #a4ddcf; background: #17312e; border: 1px solid #32645b; }
    .cs-clean-check { color: #71d2bb; font-size: 1.35rem; font-weight: 800; line-height: 1.2; }
    .cs-muted { color: var(--cs-muted); font-size: .87rem; }
    div.stButton > button[kind="primary"] { min-height: 2.75rem; background: #4e9ee9; color: #07121e;
                                                border: 1px solid #66b6fa; font-weight: 720; }
    div.stButton > button[kind="primary"]:hover { background: #72b6f2; border-color: #8cc8fa; color: #07121e; }
    div[data-testid="stDataFrame"] { border: 1px solid var(--cs-border); border-radius: 12px; overflow: hidden; }
    div[data-testid="stDownloadButton"] > button { min-height: 2.65rem; width: 100%; background: #172638;
                                                     border: 1px solid #344b62; color: var(--cs-text); font-weight: 650; }
    div[data-testid="stDownloadButton"] > button:hover { border-color: var(--cs-cyan); color: #a5eff5; }
    @media (max-width: 850px) {
        .block-container { padding: 2.75rem 1rem 2rem; }
        .cs-brand { font-size: 1.75rem; }
        .cs-local { display: none; }
        .cs-shield { width: 44px; height: 50px; }
    }
    @media (max-width: 700px) {
        [data-testid="stHorizontalBlock"] { flex-wrap: wrap; }
        [data-testid="stHorizontalBlock"] > [data-testid="column"] { flex: 1 1 100% !important; width: 100% !important; }
        .cs-header { gap: .7rem; }
    }
    </style>
    """,
    unsafe_allow_html=True,
)

st.markdown(
    """
    <div class="cs-header">
      <svg class="cs-shield" viewBox="0 0 48 56" role="img" aria-label="CredShield shield">
        <path d="M24 3 43 10v14c0 13-7.4 22-19 29C12.4 46 5 37 5 24V10L24 3Z"
          fill="#142b41" stroke="#61c7df" stroke-width="2.2" stroke-linejoin="round"/>
        <path d="m15 27 6 6 13-14" fill="none" stroke="#83dff0" stroke-width="3"
          stroke-linecap="round" stroke-linejoin="round"/>
      </svg>
      <div>
        <div class="cs-brand">CredShield</div>
        <div class="cs-tagline">Catch the leak before the push.</div>
      </div>
      <div class="cs-local">LOCAL SCANNING</div>
    </div>
    """,
    unsafe_allow_html=True,
)

with st.sidebar:
    st.markdown("### Private by design")
    st.caption("Files are scanned on this machine. Nothing is sent to an external service.")
    st.divider()
    st.markdown("**Your source stays yours**")
    st.caption("Uploads are checked in memory and are not written to disk. Findings and reports show redacted excerpts only.")
    st.caption("Detection is heuristic, so a clean scan cannot guarantee that every secret was found.")

if "credshield_upload_key" not in st.session_state:
    st.session_state["credshield_upload_key"] = 0
if "credshield_code_key" not in st.session_state:
    st.session_state["credshield_code_key"] = 0

with st.container(border=True):
    st.markdown('<div class="cs-kicker">Start here</div>', unsafe_allow_html=True)
    upload_tab, paste_tab = st.tabs(["Upload Files", "Paste Code"])
    with upload_tab:
        st.subheader("Upload code to check for exposed secrets")
        st.markdown("Drop one or more source or configuration files below, then scan them locally.")
        uploads = st.file_uploader(
            "Choose files",
            type=UPLOAD_TYPES,
            accept_multiple_files=True,
            max_upload_size=1,
            key=f"credshield_upload_{st.session_state['credshield_upload_key']}",
            help="Supported: Python, JavaScript, Java, HTML, CSS, JSON, YAML, text, and common configuration files. Maximum 1 MB per file.",
        )
        selected_uploads = uploads or []
        if selected_uploads:
            st.caption(f"{len(selected_uploads)} file(s) selected")
            for uploaded in selected_uploads:
                st.text(f"{uploaded.name} · {uploaded.size:,} bytes")
        else:
            st.caption("No files selected. You can select several files at once.")

        action_col, clear_col = st.columns([3, 1], gap="small")
        with action_col:
            upload_scan_clicked = st.button(
                "Scan for exposed secrets",
                type="primary",
                use_container_width=True,
                disabled=not selected_uploads,
                key="credshield_upload_scan",
            )
        with clear_col:
            clear_clicked = st.button(
                "Reset selection", use_container_width=True, disabled=not selected_uploads
            )

    with paste_tab:
        st.subheader("Scan a code snippet")
        st.markdown("Paste your code below to check for accidentally exposed secrets.")
        code_col, language_col = st.columns([3, 1], gap="medium")
        with language_col:
            code_language = st.selectbox(
                "Code language",
                ["Python", "JavaScript", "Java", "SQL", "Other"],
                key="credshield_code_language",
            )
        with code_col:
            pasted_code = st.text_area(
                "Code snippet",
                height=300,
                placeholder="Paste a snippet here. It is scanned in memory and is not saved.",
                key=f"credshield_code_{st.session_state['credshield_code_key']}",
                help=f"Selected language: {code_language}. CredShield uses the same local detector for every language.",
            )
        paste_scan_clicked = st.button(
            "Scan pasted code",
            type="primary",
            use_container_width=True,
            disabled=not pasted_code.strip(),
            key="credshield_paste_scan",
        )

if clear_clicked:
    st.session_state["credshield_upload_key"] += 1
    st.session_state["credshield_results"] = None
    st.session_state["credshield_message"] = None
    st.rerun()

if upload_scan_clicked:
    with st.status("Checking selected files locally…", expanded=False) as scan_status:
        results = scan_uploaded_files(selected_uploads)
        scan_status.update(label="File check complete", state="complete", expanded=False)
    st.session_state["credshield_results"] = results
    st.session_state["credshield_source"] = "upload"
    st.session_state["credshield_message"] = None
    st.session_state["credshield_upload_key"] += 1
    st.rerun()

if paste_scan_clicked:
    with st.status("Checking pasted code locally…", expanded=False) as scan_status:
        result = scan_pasted_code(pasted_code)
        scan_status.update(label="Snippet check complete", state="complete", expanded=False)
    st.session_state["credshield_results"] = [result]
    st.session_state["credshield_source"] = "paste"
    st.session_state["credshield_message"] = None
    st.session_state["credshield_code_key"] += 1
    st.rerun()

with st.expander("Advanced scanning", expanded=False):
    st.markdown("Use the existing local file or folder scanner.")
    with st.form("credshield_path_scan_form"):
        advanced_path = st.text_input(
            "Local file or folder path",
            value=str(Path(__file__).parent / "sample_files"),
            placeholder=r"C:\path\to\project",
        )
        path_scan_clicked = st.form_submit_button("Scan local path", type="primary")

if path_scan_clicked:
    candidate = Path(advanced_path.strip()).expanduser() if advanced_path.strip() else None
    if candidate is None:
        st.session_state["credshield_results"] = None
        st.session_state["credshield_message"] = ("error", "Enter a file or folder path to scan.")
    elif not candidate.exists():
        st.session_state["credshield_results"] = None
        st.session_state["credshield_message"] = ("error", "Path not found or inaccessible. Check the path and try again.")
    elif not (candidate.is_file() or candidate.is_dir()):
        st.session_state["credshield_results"] = None
        st.session_state["credshield_message"] = ("error", "Choose a regular file or directory.")
    else:
        with st.status("Scanning local path…", expanded=False) as scan_status:
            results = scan_path(candidate)
            scan_status.update(label="Path scan complete", state="complete", expanded=False)
        st.session_state["credshield_results"] = results
        st.session_state["credshield_source"] = "path"
        st.session_state["credshield_message"] = None

message = st.session_state.get("credshield_message")
if message:
    level, text = message
    getattr(st, level)(text)

results: list[FileResult] | None = st.session_state.get("credshield_results")
if results is not None:
    errors = [result for result in results if result.error]
    records = finding_records(results)
    file_summaries = file_summary_records(results)
    high_count = sum(record["severity"] == "High" for record in records)
    medium_count = sum(record["severity"] == "Medium" for record in records)
    low_count = sum(record["severity"] == "Low" for record in records)
    scanned_count = sum(summary["status"] != "skipped" for summary in file_summaries)
    files_with_findings = sum(summary["status"] == "findings" for summary in file_summaries)
    clean_files = sum(summary["status"] == "clean" for summary in file_summaries)
    skipped_files = sum(summary["status"] == "skipped" for summary in file_summaries)

    if not records and not errors:
        if st.session_state.get("credshield_source") == "paste":
            st.success("No potential exposed credentials detected in this snippet.")
        else:
            st.success("No exposed secrets detected in the scanned files.")
        st.caption("This scan is a helpful check, not a guarantee that every secret has been identified.")
    elif records:
        st.warning(f"CredShield found {len(records)} potential issue(s). Review the warnings below.")
    elif errors:
        st.info("No findings were reported. Some files were skipped or could not be read.")

    st.markdown('<div class="cs-kicker">Overview</div>', unsafe_allow_html=True)
    st.subheader("Scan summary")
    metric_cols = st.columns(5, gap="medium")
    source = st.session_state.get("credshield_source")
    total_label = "Total files uploaded" if source == "upload" else "Files submitted"
    metrics = (
        (total_label, len(file_summaries), "#6daeff"),
        ("Successfully scanned", scanned_count, "#58d6e5"),
        ("Files with findings", files_with_findings, "#ef7d87"),
        ("Clean files", clean_files, "#71d2bb"),
        ("Skipped or failed", skipped_files, "#e8bd69"),
    )
    for column, (label, value, accent) in zip(metric_cols, metrics):
        with column:
            st.markdown(
                f'<div class="cs-metric" style="--accent:{accent}">'
                f'<div class="cs-metric-label">{label}</div>'
                f'<div class="cs-metric-value">{value}</div></div>',
                unsafe_allow_html=True,
            )

    st.markdown('<div class="cs-kicker">File-by-file status</div>', unsafe_allow_html=True)
    st.subheader("Files checked")
    for summary in file_summaries:
        with st.container(border=True):
            if summary["status"] == "clean":
                status_col, path_col, detail_col = st.columns([0.35, 3, 2], gap="small")
                with status_col:
                    st.markdown('<span class="cs-clean-check">✓</span>', unsafe_allow_html=True)
                with path_col:
                    st.text(str(summary["file_path"]))
                with detail_col:
                    st.success("No potential exposures detected")
            elif summary["status"] == "findings":
                severity = str(summary["severity"])
                risk_class = {"High": "high", "Medium": "medium", "Low": "low"}.get(severity, "low")
                status_col, path_col, detail_col = st.columns([1.05, 2.5, 2], gap="small")
                with status_col:
                    st.markdown(
                        f'<span class="cs-risk cs-risk-{risk_class}">{severity.upper()} RISK</span>',
                        unsafe_allow_html=True,
                    )
                with path_col:
                    st.text(str(summary["file_path"]))
                with detail_col:
                    st.caption(f"{summary['finding_count']} potential exposure(s)")
            else:
                status_col, path_col, message_col = st.columns([1, 1.6, 3], gap="small")
                with status_col:
                    st.warning("Skipped / failed")
                with path_col:
                    st.text(str(summary["file_path"]))
                with message_col:
                    st.caption(str(summary["message"]))

    st.markdown('<div class="cs-kicker">Risk overview</div>', unsafe_allow_html=True)
    risk_cols = st.columns(4, gap="medium")
    risk_metrics = (
        ("Potential exposures", len(records), "#58d6e5"),
        ("High risk", high_count, "#ef7d87"),
        ("Medium risk", medium_count, "#e8bd69"),
        ("Low risk", low_count, "#71d2bb"),
    )
    for column, (label, value, accent) in zip(risk_cols, risk_metrics):
        with column:
            st.markdown(
                f'<div class="cs-metric" style="--accent:{accent}">'
                f'<div class="cs-metric-label">{label}</div>'
                f'<div class="cs-metric-value">{value}</div></div>',
                unsafe_allow_html=True,
            )

    st.markdown('<div class="cs-kicker">Review</div>', unsafe_allow_html=True)
    st.subheader("Potential exposures")
    if records:
        with st.expander("Filter findings", expanded=False):
            filter_col_a, filter_col_b = st.columns([1, 2])
            severities = ["High", "Medium", "Low"]
            types = sorted({str(record["credential_type"]) for record in records})
            with filter_col_a:
                selected_severities = st.multiselect("Risk level", severities, default=severities)
            with filter_col_b:
                selected_types = st.multiselect("Exposure type", types, default=types)

        visible_records = [
            record
            for record in records
            if record["severity"] in selected_severities and record["credential_type"] in selected_types
        ]
        for record in visible_records:
            kind = str(record["credential_type"])
            severity = str(record["severity"])
            title, explanation, steps = finding_guidance(kind, str(record["excerpt"]))
            risk_class = {"High": "high", "Medium": "medium", "Low": "low"}.get(severity, "low")
            with st.container(border=True):
                st.markdown(
                    f'<span class="cs-risk cs-risk-{risk_class}">{severity.upper()} RISK</span>',
                    unsafe_allow_html=True,
                )
                st.subheader(title)
                st.text(f"File: {record['file_path']}  ·  Line: {record['line_number']}")
                st.write(explanation)
                st.code(str(record["excerpt"]), language=None)
                with st.expander("What should you do?"):
                    for step in steps:
                        st.markdown(f"- {step}")

        st.markdown('<div class="cs-kicker">Reports</div>', unsafe_allow_html=True)
        with st.container(border=True):
            st.markdown("**Download filtered findings**")
            st.caption("Reports include the findings shown above and redacted excerpts only.")
            export_col_a, export_col_b = st.columns(2, gap="medium")
            with export_col_a:
                st.download_button(
                    "Download JSON report",
                    data=records_to_json(visible_records),
                    file_name="credshield-report.json",
                    mime="application/json",
                    use_container_width=True,
                )
            with export_col_b:
                st.download_button(
                    "Download CSV report",
                    data=records_to_csv(visible_records),
                    file_name="credshield-report.csv",
                    mime="text/csv",
                    use_container_width=True,
                )
    elif not errors:
        st.caption("No potential exposures to review.")

    with st.expander("Text report summary"):
        st.code(format_report(results), language=None)
