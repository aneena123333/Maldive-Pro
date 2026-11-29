import os

import pandas as pd
import streamlit as st

from maldive.analyzer import analyze_file
from maldive.intel import load_blocklist, vt_lookup
from maldive.iocs import iocs_to_rows
from maldive.reporting import build_ioc_csv, build_json, build_pdf
from maldive.storage import clear_history, delete_scan, get_scan, init_db, recent_scans, save_scan, sightings
from maldive.urlcheck import inspect_url
from maldive.yara_engine import (RULES_DIR, delete_rule_file, describe_rules, load_rules, save_rule_file, test_rule_text,
                                 validate_rule_text, yara_status)

MAX_UPLOAD_MB = 50
VERSION = "3.0"

st.set_page_config(page_title=f"MalDive Pro {VERSION}", page_icon="⚓", layout="wide")
init_db()

st.markdown("""
<style>
.block-container {padding-top: 1.6rem;}
[data-testid="stAppViewContainer"] {background: #0b1220;}
[data-testid="stSidebar"] {background: #111b2e;}
</style>
""", unsafe_allow_html=True)


@st.cache_resource
def blocklist():
    return load_blocklist()


@st.cache_data(show_spinner=False, max_entries=25)
def cached_analysis(name, data):
    return analyze_file(name, data, blocklist=blocklist())


def secret_vt_key():
    try:
        return st.secrets.get("VT_API_KEY", "")
    except Exception:  # no secrets file configured
        return ""


st.title(f"⚓ MalDive Pro {VERSION}")
st.caption("Static malware triage • IOC extraction • MITRE ATT&CK mapping • Investigation reports")

page = st.sidebar.radio("Navigation", ["File Analysis", "YARA Rules", "URL Triage", "Scan History", "About & Safety"])
st.sidebar.divider()
defang_iocs = st.sidebar.toggle("Defang indicators in tables", value=True,
                                help="Shows hxxp://example[.]com so indicators cannot be clicked by accident.")
vt_key = st.sidebar.text_input("VirusTotal API key (optional)", type="password",
                               value=os.environ.get("VT_API_KEY", "") or secret_vt_key(),
                               help="Only the SHA-256 hash is sent, and only when you press the lookup button.")

SEV_ICON = {"Low": "🟢", "Medium": "🟡", "High": "🟠", "Critical": "🔴"}
YARA_SEV_ICON = {"info": "⚪", "low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}


def render_yara_matches(matches):
    for m in matches:
        title = f"{YARA_SEV_ICON.get(m['severity'], '')} {m['rule']} ({m['severity']})"
        with st.expander(title, expanded=True):
            if m["description"]:
                st.write(m["description"])
            st.caption(f"File: {m['file']} • ATT&CK: {', '.join(m['mitre']) or '-'} • Tags: {', '.join(m['tags']) or '-'}")
            if m["strings"]:
                st.dataframe(pd.DataFrame(m["strings"]).rename(columns={"id": "String", "offset": "Offset", "length": "Length",
                                                                         "preview": "Matched data"}), hide_index=True)


def render_result(result, key, scan_id=None):
    """Render one analysis result. ``key`` keeps widget ids unique across files."""
    a, b, c, d = st.columns(4)
    a.metric("Size", f"{result['size']:,} bytes")
    b.metric("Entropy", f"{result['entropy']:.2f} / 8")
    c.metric("Risk score", f"{result['risk_score']} / 100")
    d.metric("Assessment", f"{SEV_ICON.get(result['severity'], '')} {result['severity']}")
    st.progress(min(result["risk_score"], 100) / 100)
    message = result.get("summary", "")
    {"Critical": st.error, "High": st.error, "Medium": st.warning}.get(result["severity"], st.success)(message)
    st.caption("Risk score is a heuristic triage indicator, not a malware verdict.")
    if scan_id is not None:
        seen = sightings(result["hashes"]["sha256"], exclude_id=scan_id)
        if seen:
            st.info(f"This exact file (SHA-256) was analysed {seen} time(s) before.")
    if result.get("scan_truncated"):
        st.warning("File is larger than the scan window; string, IOC and rule scanning covered the first 16 MB only.")

    tabs = st.tabs(["Overview", "Hashes", "Indicators", "Strings", "PE details", "YARA", "Threat intel", "Raw JSON"])

    with tabs[0]:
        t = result["type_info"]
        st.write("**Detected type:**", f"{t['description']} (`{t['mime']}`)")
        st.write("**Magic bytes:**", f"`{t['magic_hex']}`")
        if t["extension_mismatch"]:
            st.warning(f"Extension `.{t['extension']}` does not match the real file type.")
        if t["double_extension"]:
            st.warning("Filename uses a double extension, a common masquerading trick.")
        if t["rtlo_in_filename"]:
            st.error("Filename contains a right-to-left override character.")
        st.write("**Score breakdown**")
        rows = [{"Points": f"+{x['points']}", "Finding": x["reason"], "ATT&CK": ", ".join(x["mitre"]) or "-"}
                for x in result["breakdown"] if x["points"] > 0]
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True)
        else:
            st.write("No configured heuristic triggers were found.")
        if result["mitre"]:
            st.write("**MITRE ATT&CK techniques (indicative)**")
            st.dataframe(pd.DataFrame(result["mitre"]).rename(columns={"id": "Technique", "name": "Name"}), hide_index=True)
        if result.get("entropy_map"):
            st.write("**Entropy across the file** (values near 8 suggest compressed or encrypted data)")
            st.line_chart(pd.DataFrame({"entropy": result["entropy_map"]}), height=180)

    with tabs[1]:
        h = result["hashes"]
        lines = [f"{k.upper():8}{v}" for k, v in h.items()]
        st.code("\n".join(lines))

    with tabs[2]:
        iocs = result["iocs"]
        rows = iocs_to_rows(iocs, defanged=defang_iocs)
        if rows:
            st.dataframe(pd.DataFrame(rows), hide_index=True)
            st.download_button("Download IOCs (CSV)", build_ioc_csv(result, defanged=defang_iocs),
                               file_name="maldive_iocs.csv", mime="text/csv", key=f"ioc_{key}")
        else:
            st.write("No indicators extracted.")
        if iocs.get("filtered_benign"):
            st.caption(f"{iocs['filtered_benign']} well-known benign domain(s) (e.g. Microsoft, W3C) were filtered out as noise.")

    with tabs[3]:
        details = result.get("string_details") or [{"value": s, "encoding": "?"} for s in result["strings"]]
        st.caption(f"{result['string_count']:,} strings found (ASCII + UTF-16LE); showing up to {len(details)}.")
        query = st.text_input("Filter strings", key=f"flt_{key}")
        enc = st.selectbox("Encoding", ["all", "ascii", "utf-16le"], key=f"enc_{key}")
        shown = [s["value"] for s in details
                 if (enc == "all" or s["encoding"] == enc) and query.lower() in s["value"].lower()]
        st.code("\n".join(shown[:300]) or "No matching strings.")

    with tabs[4]:
        pe = result.get("pe")
        if not pe:
            st.info("No PE metadata available. This file is not a Windows PE executable.")
        else:
            m1, m2, m3, m4 = st.columns(4)
            m1.metric("Machine", pe.get("machine", "?"))
            m2.metric("Subsystem", pe.get("subsystem", "?"))
            m3.metric("Compiled (UTC)", (pe.get("compiled_utc") or "n/a")[:19])
            m4.metric("Overlay", f"{pe.get('overlay_size', 0):,} B")
            st.write("**Kind:**", "DLL" if pe.get("is_dll") else "Executable",
                     "• 64-bit" if pe.get("is_64bit") else "• 32-bit",
                     "• Signature data present (not verified)" if pe.get("has_signature_data") else "• Unsigned")
            st.write("**Entry point:**", f"{pe.get('entry_point_rva')} in section `{pe.get('entry_point_section')}`")
            st.write("**Hardening:**", f"ASLR {'on' if pe.get('aslr') else 'off'}, DEP {'on' if pe.get('dep_nx') else 'off'}, "
                                       f"CFG {'on' if pe.get('cfg') else 'off'}")
            if pe.get("imphash"):
                st.write("**Imphash:**", f"`{pe['imphash']}`")
            for an in pe["anomalies"]:
                st.write("⚠️", an["text"])
            st.write("**Sections**")
            st.dataframe(pd.DataFrame(pe["sections"]), hide_index=True)
            if pe.get("pefile_note"):
                st.info(pe["pefile_note"])
            if pe["suspicious_imports"]:
                st.write("**Suspicious import groups**")
                for cat, d_ in pe["suspicious_imports"].items():
                    st.write(f"• **{cat}**: {', '.join(d_['apis'])}")
            if pe["imports"]:
                st.write(f"**Imports** ({pe['import_count']} functions)")
                for imp in pe["imports"]:
                    with st.expander(f"{imp['dll']} ({imp['count']})"):
                        st.code(", ".join(imp["functions"]))
            if pe["exports"]:
                with st.expander(f"Exports ({len(pe['exports'])})"):
                    st.code(", ".join(pe["exports"]))

    with tabs[5]:
        yara = result["yara"]
        if not yara["available"]:
            st.error(yara["status"])
        else:
            st.caption(f"YARA {yara.get('version')}: {yara['status']}")
        for err in yara.get("errors", []):
            st.error(f"{err['file']}: {err['error']}")
        if yara["matches"]:
            render_yara_matches(yara["matches"])
        elif yara["available"]:
            st.success("No YARA rules matched. Manage rules on the YARA Rules page.")

    with tabs[6]:
        local = result["intel"]["local_blocklist_matches"]
        if local:
            for mth in local:
                st.error(f"Local blocklist hit ({mth['algorithm']}): {mth['label']}")
        else:
            st.write("No match in the local hash blocklist (`data/known_bad_hashes.txt`).")
        st.write("**VirusTotal (hash lookup only, opt-in)**")
        st.caption("Sends only the SHA-256 hash to VirusTotal. The file itself is never uploaded.")
        cache = st.session_state.setdefault("vt", {})
        sha = result["hashes"]["sha256"]
        if st.button("Look up this hash on VirusTotal", key=f"vt_{key}"):
            with st.spinner("Querying VirusTotal…"):
                cache[sha] = vt_lookup(sha, api_key=vt_key)
        vt = cache.get(sha)
        if vt:
            if vt["status"] == "found":
                (st.error if vt["malicious"] >= 5 else st.warning if vt["malicious"] else st.success)(
                    f"{vt['malicious']} malicious, {vt['suspicious']} suspicious, {vt['harmless']} harmless, "
                    f"{vt['undetected']} undetected engines. Label: {vt.get('suggested_label') or 'n/a'}")
                st.markdown(f"[Open on VirusTotal]({vt['link']})")
            else:
                st.info(vt["message"])

    with tabs[7]:
        st.json({k: v for k, v in result.items() if k not in ("string_details",)})

    vt = st.session_state.get("vt", {}).get(result["hashes"]["sha256"])
    c1, c2 = st.columns(2)
    c1.download_button("Download JSON report", build_json(result, vt), file_name="maldive_analysis.json",
                       mime="application/json", key=f"json_{key}")
    c2.download_button("Download PDF report", build_pdf(result, vt), file_name="maldive_analysis.pdf",
                       mime="application/pdf", key=f"pdf_{key}")


if page == "File Analysis":
    st.subheader("Static file analysis")
    st.warning("Files are inspected as data only. MalDive does not execute, unpack, or detonate uploaded files.")
    uploads = st.file_uploader("Choose one or more files to inspect", accept_multiple_files=True,
                               help="For your own lab samples only. Do not upload confidential files.")
    results = []
    for up in uploads or []:
        data = up.getvalue()
        if len(data) > MAX_UPLOAD_MB * 1024 * 1024:
            st.error(f"{up.name}: larger than the {MAX_UPLOAD_MB} MB limit; skipped.")
            continue
        with st.spinner(f"Inspecting {up.name} locally…"):
            res = cached_analysis(up.name, data)
        saved = st.session_state.setdefault("saved", {})
        token = (up.name, res["hashes"]["sha256"])
        if token not in saved:  # save once per file, not on every Streamlit rerun
            saved[token] = save_scan(res)
        results.append((res, saved[token]))

    if len(results) > 1:
        st.write("**Batch summary**")
        st.dataframe(pd.DataFrame([{"File": r["filename"], "Type": r["file_type"], "Score": r["risk_score"],
                                    "Severity": r["severity"], "SHA256": r["hashes"]["sha256"]} for r, _ in results]),
                     hide_index=True)
        names = [f"{i + 1}. {r['filename']}" for i, (r, _) in enumerate(results)]
        choice = st.selectbox("Inspect in detail", names)
        idx = names.index(choice)
    else:
        idx = 0
    if results:
        res, sid = results[idx]
        st.divider()
        st.write("**File:**", res["filename"])
        render_result(res, key=f"{idx}_{res['hashes']['sha256'][:12]}", scan_id=sid)

elif page == "YARA Rules":
    st.subheader("YARA rules")
    status = yara_status()
    if status["available"]:
        st.success(f"YARA engine {status['version']} is ready. Every file in `rules/` is applied to each analysed file.")
    else:
        st.error(status["message"])
    t_rules, t_add, t_lab = st.tabs(["Installed rules", "Add rules", "YARA Lab"])

    with t_rules:
        info = describe_rules()
        if info:
            st.dataframe(pd.DataFrame([{"File": i["file"], "Rules": len(i["rules"]), "Names": ", ".join(i["rules"])} for i in info]),
                         hide_index=True)
            if status["available"]:
                _, compile_errors = load_rules()
                for file_name, err in compile_errors:
                    st.error(f"{file_name} failed to compile: {err}")
            victim = st.selectbox("Rule file", [i["file"] for i in info])
            if st.button("Delete selected rule file"):
                st.success("Deleted.") if delete_rule_file(victim) else st.error("Could not delete that file.")
                st.rerun()
        else:
            st.info("No rule files yet. Add one on the next tab.")

    with t_add:
        st.caption("Rules are validated by the YARA compiler before they are saved into the `rules/` folder.")
        up = st.file_uploader("Upload a .yar / .yara file", type=["yar", "yara", "txt"], key="yara_up")
        text = up.getvalue().decode("utf-8", errors="replace") if up else ""
        text = st.text_area("…or paste rule text", value=text, height=260, key="yara_text")
        fname = st.text_input("Save as", value=(up.name if up else "my_rules.yar"))
        c1, c2 = st.columns(2)
        if c1.button("Validate"):
            ok, msg = validate_rule_text(text)
            (st.success if ok else st.error)(msg)
        if c2.button("Save to rules folder", type="primary"):
            ok, msg = save_rule_file(fname, text)
            (st.success if ok else st.error)(msg)

    with t_lab:
        st.caption("Test a rule against a sample without saving anything. The sample is inspected as bytes only.")
        lab_rule = st.text_area("Rule", height=220, key="lab_rule", value=(
            'rule Lab_Example\n{\n    meta:\n        description = "Demo rule"\n        severity = "low"\n'
            '    strings:\n        $a = "hello" nocase\n    condition:\n        $a\n}\n'))
        sample = st.file_uploader("Sample file", key="lab_sample")
        if st.button("Run rule", type="primary"):
            if not sample:
                st.error("Upload a sample first.")
            else:
                found, msg = test_rule_text(lab_rule, sample.getvalue(), sample.name)
                (st.success if found else st.info)(msg)
                render_yara_matches(found)

elif page == "URL Triage":
    st.subheader("URL pattern triage")
    st.info("This performs local syntax and pattern checks only. It does not visit the URL or verify whether a site is malicious.")
    raw = st.text_area("Enter one or more URLs (one per line)", placeholder="https://example.com/login", height=120)
    if st.button("Inspect URLs", type="primary"):
        urls = [u.strip() for u in raw.splitlines() if u.strip()][:100]
        if not urls:
            st.error("Enter a URL first.")
        else:
            results = [inspect_url(u) for u in urls]
            st.dataframe(pd.DataFrame([{"URL (defanged)": r["defanged"], "Score": r["score"], "Severity": r["severity"],
                                        "Signals": len(r["signals"])} for r in results]), hide_index=True)
            for r in results:
                with st.expander(f"{r['severity']} ({r['score']}/100) – {r['defanged']}"):
                    for item in r["signals"] or ["No configured suspicious patterns found."]:
                        st.write("•", item)
                    st.caption(r["disclaimer"])
            st.download_button("Download results (CSV)", pd.DataFrame(results).drop(columns=["signals"]).to_csv(index=False),
                               file_name="maldive_url_triage.csv", mime="text/csv")

elif page == "Scan History":
    st.subheader("Local scan history")
    search = st.text_input("Search by filename or SHA-256")
    rows = recent_scans(search=search)
    if rows:
        df = pd.DataFrame(rows)
        st.dataframe(df, hide_index=True)
        st.download_button("Export history (CSV)", df.to_csv(index=False), file_name="maldive_history.csv", mime="text/csv")
        scan_id = st.selectbox("Open a saved scan", [r["ID"] for r in rows],
                               format_func=lambda i: next(f"#{r['ID']} – {r['File']} ({r['Severity']})" for r in rows if r["ID"] == i))
        c1, c2 = st.columns(2)
        if c1.button("View saved report"):
            report = get_scan(scan_id)
            if report:
                render_result(report, key=f"hist_{scan_id}")
            else:
                st.info("This entry was created by an older version and has no stored report.")
        if c2.button("Delete this entry"):
            delete_scan(scan_id)
            st.rerun()
        with st.expander("Danger zone"):
            if st.checkbox("I understand this deletes all history") and st.button("Clear all history"):
                clear_history()
                st.rerun()
    else:
        st.info("No scans saved yet.")

else:
    st.subheader(f"About MalDive Pro {VERSION}")
    st.markdown(f"""
**Purpose:** A defensive malware-triage learning project demonstrating file-type identification, hashing, entropy analysis,
string and IOC extraction, PE inspection, MITRE ATT&CK-mapped rule detection, YARA scanning with a bundled rule pack, local threat-intel matching,
SQLite history, and report generation.

**What's new in {VERSION}:** magic-byte type detection and masquerading checks, UTF-16 strings, richer IOCs (registry, paths,
validated wallets), 15 built-in ATT&CK-mapped rules, PE anomaly analysis (packers, RWX sections, entry point, overlay,
imphash), transparent score breakdown, local hash blocklist, opt-in VirusTotal hash lookup, built-in YARA engine with rule manager and lab, batch upload,
improved URL triage, full-report scan history.

**Limitations**
- Static analysis only. No dynamic execution, sandboxing, unpacking, or behavioural monitoring.
- Compressed or encrypted content (including data inside ZIP/Office files) is not inspected.
- Heuristic scores are educational signals, not proof of maliciousness; legitimate admin tools can score high.
- URL checks are local pattern checks and never contact the destination.
- The VirusTotal lookup sends only a SHA-256 hash, only when you press the button, and needs your own API key.

**Safe use:** Analyse only files you own or are authorized to inspect. Use an isolated lab environment for suspicious
samples. Never open or execute an unknown sample just to test this application.
""")
