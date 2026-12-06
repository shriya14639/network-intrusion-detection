"""
NIDS Sentinel — unified Streamlit application.

Team Nexus — Shriya Sriram, Shaarvari Swaroop, Shrutha.

Single-file UI over the `nids` package: login + RBAC, a live streaming monitor,
batch upload & detect, alert triage, model evaluation, CSV/PDF reports, and an
admin console with the audit trail. Prototype for learning/synthetic data —
not production network defence and not proof that an attack occurred.
"""

from __future__ import annotations

import pandas as pd
import plotly.express as px
import streamlit as st

from nids import auth, config, db, detection, evaluation, report_pdf, validate
from nids.config import SEVERITY_COLORS, SEVERITY_ORDER, STATUS_OPTIONS, to_ist_str
from nids.stream import LiveStream

st.set_page_config(page_title="NIDS Sentinel", page_icon="🛡️", layout="wide")
db.init_db()
S = st.session_state

# --------------------------------------------------------------------------- #
# Theme
# --------------------------------------------------------------------------- #
_CSS = f"""
<style>
.stApp {{ background-color: {config.THEME['bg_dark']}; }}
section[data-testid="stSidebar"] {{ background-color: #0d131f; border-right: 1px solid {config.THEME['border']}; }}
h1, h2, h3, h4 {{ color: {config.THEME['text_main']}; letter-spacing: .2px; }}
div[data-testid="stMetric"] {{
    background: {config.THEME['bg_card']}; border: 1px solid {config.THEME['border']};
    border-radius: 10px; padding: 14px 16px;
}}
div[data-testid="stMetricValue"] {{ color: {config.THEME['primary']}; font-weight: 700; }}
.stButton>button {{
    background: {config.THEME['bg_input']}; color: {config.THEME['text_main']};
    border: 1px solid {config.THEME['border']}; border-radius: 8px; font-weight: 600;
}}
.stButton>button:hover {{ border-color: {config.THEME['primary']}; color: {config.THEME['primary']}; }}
.badge {{ padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
.sev-High {{ background: rgba(244,63,94,.15); color: {config.THEME['danger']}; border:1px solid rgba(244,63,94,.35); }}
.sev-Medium {{ background: rgba(251,191,36,.15); color: {config.THEME['warning']}; border:1px solid rgba(251,191,36,.35); }}
.sev-Low {{ background: rgba(56,189,248,.15); color: {config.THEME['primary']}; border:1px solid rgba(56,189,248,.35); }}
.brand {{ font-size: 22px; font-weight: 800; color: {config.THEME['text_main']}; }}
.brand span {{ color: {config.THEME['primary']}; }}
.muted {{ color: {config.THEME['text_muted']}; font-size: 13px; }}
.feed-row {{ border-bottom: 1px solid {config.THEME['border']}; padding: 6px 0; font-size: 13px; }}
</style>
"""
st.markdown(_CSS, unsafe_allow_html=True)


def sev_badge(sev: str) -> str:
    return f'<span class="badge sev-{sev}">{sev}</span>'


def guard(action: str) -> None:
    """Server-side permission check (not merely hiding a nav item)."""
    if not auth.can(S.get("user"), action):
        if S.get("user"):
            db.log_action(S["user"]["user_id"], f"DENIED:{action}", outcome="fail")
        st.error("You do not have permission for this action.")
        st.stop()


# --------------------------------------------------------------------------- #
# Login
# --------------------------------------------------------------------------- #
def login_page() -> None:
    st.markdown('<div class="brand">🛡️ NIDS <span>Sentinel</span></div>', unsafe_allow_html=True)
    st.caption("Network Intrusion Detection System — prototype. Synthetic/approved data only; "
               "alerts are indicators, not proof of an attack.")
    with st.form("login"):
        email = st.text_input("Email", value="")
        pw = st.text_input("Password", type="password")
        ok = st.form_submit_button("Log in", use_container_width=True)
    if ok:
        user = auth.login(email, pw)
        if user:
            S["user"] = user
            db.log_action(user["user_id"], "login")
            st.rerun()
        else:
            st.error("Invalid credentials.")
    st.info("Demo logins — admin@demo.com / admin123 · analyst@demo.com / analyst123 · "
            "viewer@demo.com / viewer123  (change before any real use)")


# --------------------------------------------------------------------------- #
# Shared chart helpers
# --------------------------------------------------------------------------- #
def severity_bar(counts: dict, title: str):
    data = pd.DataFrame({"severity": SEVERITY_ORDER,
                         "count": [counts.get(s, 0) for s in SEVERITY_ORDER]})
    fig = px.bar(data, x="severity", y="count", title=title, color="severity",
                 color_discrete_map=SEVERITY_COLORS, category_orders={"severity": SEVERITY_ORDER})
    fig.update_layout(showlegend=False, paper_bgcolor="rgba(0,0,0,0)",
                      plot_bgcolor="rgba(0,0,0,0)", font_color=config.THEME["text_main"],
                      margin=dict(t=40, b=10, l=10, r=10), height=300)
    return fig


def attack_bar(counts: dict, title: str):
    if not counts:
        return None
    data = (pd.DataFrame({"attack": list(counts), "count": list(counts.values())})
            .sort_values("count", ascending=True))
    fig = px.bar(data, x="count", y="attack", orientation="h", title=title)
    fig.update_traces(marker_color=config.THEME["primary"])
    fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                      font_color=config.THEME["text_main"], margin=dict(t=40, b=10, l=10, r=10),
                      height=300, yaxis_title="", xaxis_title="")
    return fig


# --------------------------------------------------------------------------- #
# Dashboard
# --------------------------------------------------------------------------- #
def dashboard_page() -> None:
    st.header("Dashboard")
    s = db.summary()
    c = st.columns(4)
    c[0].metric("Records (latest dataset)", f"{s['total_records']:,}")
    c[1].metric("Total alerts", f"{s['total_alerts']:,}")
    c[2].metric("High severity", s["high"])
    c[3].metric("Detection runs", s["total_runs"])

    rows = db.get_alerts()
    if not rows:
        st.info("No alerts yet. Upload a dataset and run detection, or start the Live Monitor.")
        return

    df = pd.DataFrame(rows)
    sev_counts = df["severity"].value_counts().to_dict()
    atk_counts = df["attack_type"].value_counts().to_dict()
    l, r = st.columns(2)
    l.plotly_chart(severity_bar(sev_counts, "Severity distribution"), use_container_width=True)
    r.plotly_chart(attack_bar(atk_counts, "Alerts by attack type"), use_container_width=True)

    df["hour"] = pd.to_datetime(df["timestamp"], errors="coerce").dt.floor("h")
    tl = df.dropna(subset=["hour"]).groupby("hour").size().reset_index(name="alerts")
    if not tl.empty:
        fig = px.line(tl, x="hour", y="alerts", title="Alerts over time", markers=True)
        fig.update_traces(line_color=config.THEME["primary"])
        fig.update_layout(paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
                          font_color=config.THEME["text_main"], margin=dict(t=40, b=10, l=10, r=10), height=300)
        st.plotly_chart(fig, use_container_width=True)


# --------------------------------------------------------------------------- #
# Live Monitor
# --------------------------------------------------------------------------- #
def _load_source_records(label: str):
    """Return parsed records from an uploaded or bundled CSV, or None."""
    if label == "Use last uploaded dataset" and S.get("clean_records"):
        return S["clean_records"]
    return None


def live_monitor_page() -> None:
    st.header("Live Monitor")
    st.caption("Replays traffic record-by-record through the stateful engine. Alerts stream in live "
               "as the sliding-window rules build up — just like a real feed.")

    can_run = auth.can(S.get("user"), "run_live")
    ls: LiveStream | None = S.get("live")

    # --- controls ---
    ctl = st.columns([1.4, 1, 1, 1])
    with ctl[0]:
        src = st.selectbox("Source", ["Upload a CSV", "Use last uploaded dataset"],
                           disabled=not can_run)
    with ctl[1]:
        S["live_speed"] = st.select_slider("Records / sec", options=[5, 10, 20, 40, 80],
                                           value=S.get("live_speed", 20), disabled=not can_run)
    up = None
    if src == "Upload a CSV" and can_run:
        up = st.file_uploader("Traffic CSV", type=["csv"], key="live_up")

    b = st.columns([1, 1, 1, 3])
    start = b[0].button("▶ Start", disabled=not can_run, use_container_width=True)
    pause = b[1].button("⏸ Pause/Resume", disabled=not can_run or ls is None, use_container_width=True)
    reset = b[2].button("⏹ Stop", disabled=not can_run or ls is None, use_container_width=True)

    if not can_run:
        st.info("You have read-only access. Ask an analyst/admin to start a live session; "
                "results still appear here and on the Dashboard.")

    if start:
        guard("run_live")
        records = None
        if up is not None:
            clean, rejected, errors = validate.validate_csv(up.getvalue(), up.name)
            if errors:
                for e in errors:
                    st.error(e)
            else:
                records = clean
                if rejected:
                    st.warning(f"{len(rejected)} malformed rows skipped.")
        else:
            records = _load_source_records(src)
        if not records:
            st.error("No records to stream. Upload a CSV or run an upload first.")
        else:
            S["live"] = LiveStream(records, dataset_id=None, user_id=S["user"]["user_id"],
                                   feed_size=60)
            S["live_running"] = True
            st.rerun()

    if pause and ls is not None:
        S["live_running"] = not S.get("live_running", False)

    if reset and ls is not None:
        ls.finalize()
        S["live"] = None
        S["live_running"] = False
        st.rerun()

    _render_live(S.get("live"))


@st.fragment(run_every=1)
def _render_live(ls: LiveStream | None) -> None:
    if ls is None:
        st.info("Idle. Press Start to begin streaming.")
        return

    running = S.get("live_running", False)
    if running and not ls.done:
        ls.step(S.get("live_speed", 20))

    status = "✅ Completed" if ls.done else ("🟢 Streaming" if running else "⏸ Paused")
    st.markdown(f"**Run #{ls.run_id}** &nbsp; {status}", unsafe_allow_html=True)
    st.progress(ls.progress, text=f"{ls.cursor:,} / {ls.total:,} records")

    m = st.columns(4)
    m[0].metric("Processed", f"{ls.cursor:,}")
    m[1].metric("Alerts", f"{ls.alert_count:,}")
    m[2].metric("High", ls.severity_counts.get("High", 0))
    rate = (ls.alert_count / ls.cursor * 100) if ls.cursor else 0
    m[3].metric("Alert rate", f"{rate:.1f}%")

    left, right = st.columns([1, 1])
    with left:
        st.plotly_chart(severity_bar(ls.severity_counts, "Severity (live)"),
                        use_container_width=True, key=f"lsev_{ls.cursor}")
    with right:
        fig = attack_bar(ls.attack_counts, "Attack types (live)")
        if fig:
            st.plotly_chart(fig, use_container_width=True, key=f"latk_{ls.cursor}")
        else:
            st.caption("No alerts yet…")

    st.subheader("Live alert feed")
    if not ls.feed:
        st.caption("Waiting for the first detection…")
    else:
        for a in list(ls.feed)[:20]:
            st.markdown(
                f'<div class="feed-row">{sev_badge(a["severity"])} '
                f'<b>{a["attack_type"]}</b> &nbsp;·&nbsp; {a["source_ip"]} → '
                f'{a["destination_ip"]}:{a.get("destination_port") or "—"} '
                f'<span class="muted">({a["protocol"]}, conf {a["confidence"]:.2f}, '
                f'{to_ist_str(a["timestamp"], suffix="")})</span></div>',
                unsafe_allow_html=True,
            )


# --------------------------------------------------------------------------- #
# Upload & Detect (batch)
# --------------------------------------------------------------------------- #
def upload_page() -> None:
    guard("upload")
    st.header("Upload & Detect")
    st.info("Required columns: " + ", ".join(sorted(config.REQUIRED_COLUMNS)) +
            " · optional: packet_length, duration, label. Older src_ip/dst_ip/bytes headers are accepted too.")
    up = st.file_uploader("Traffic CSV", type=["csv"])
    if not up:
        return

    clean, rejected, errors = validate.validate_csv(up.getvalue(), up.name)
    if errors:
        db.log_action(S["user"]["user_id"], f"upload {up.name}", outcome="fail")
        for e in errors:
            st.error(e)
        return

    a, b = st.columns(2)
    a.metric("Accepted rows", f"{len(clean):,}")
    b.metric("Rejected rows", f"{len(rejected):,}")
    if rejected:
        with st.expander(f"View {len(rejected)} rejected rows"):
            st.dataframe(pd.DataFrame(rejected), use_container_width=True)

    S["clean_records"] = clean  # also available to the Live Monitor
    if st.button("Save dataset & run detection", type="primary"):
        guard("run_detection")
        uid = S["user"]["user_id"]
        ds = db.add_dataset(up.name, uid, len(clean), len(rejected))
        db.log_action(uid, f"upload {up.name}", details=f"{len(clean)} rows")
        result = detection.run_detection(clean, dataset_id=ds, user_id=uid)
        st.success(f"Run {result['run_id']} complete: {result['total_alerts']} alerts "
                   f"from {result['total_records']} records.")


# --------------------------------------------------------------------------- #
# Alerts + triage
# --------------------------------------------------------------------------- #
def _filter_ui(prefix: str) -> dict:
    c = st.columns(4)
    f = {
        "severity": c[0].multiselect("Severity", SEVERITY_ORDER, key=prefix + "sev"),
        "protocol": c[1].multiselect("Protocol", ["TCP", "UDP", "ICMP"], key=prefix + "pro"),
        "status": c[2].multiselect("Status", STATUS_OPTIONS, key=prefix + "st"),
        "search": c[3].text_input("Search (IP / type / proto)", key=prefix + "q").strip(),
    }
    return {k: v for k, v in f.items() if v}


def alerts_page() -> None:
    guard("alerts")
    st.header("Alerts")
    f = _filter_ui("a_")
    rows = db.get_alerts(f)
    st.write(f"**{len(rows)}** alerts")
    if not rows:
        return

    df = pd.DataFrame(rows)
    show = df[["alert_id", "timestamp", "severity", "attack_type", "source_ip",
               "destination_ip", "destination_port", "protocol", "confidence", "review_status"]].copy()
    show["timestamp"] = show["timestamp"].map(lambda t: to_ist_str(t, suffix=""))
    st.dataframe(show, use_container_width=True, hide_index=True)

    sel = st.selectbox("Inspect alert", df["alert_id"])
    rec = df[df["alert_id"] == sel].iloc[0].to_dict()
    with st.container(border=True):
        st.markdown(f"{sev_badge(rec['severity'])} **{rec['attack_type']}** "
                    f"— rule: {rec.get('rule_name') or '—'}", unsafe_allow_html=True)
        st.markdown(f"**Flow:** {rec['source_ip']}:{rec.get('source_port') or '—'} → "
                    f"{rec['destination_ip']}:{rec.get('destination_port') or '—'} ({rec['protocol']})")
        if rec.get("mitre_id"):
            st.markdown(f"**MITRE ATT&CK:** {rec['mitre_id']} · {rec.get('mitre_name')} "
                        f"({rec.get('mitre_tactic')})")
        st.markdown(f"**Why:** {rec.get('description') or '—'}")
        if rec.get("evidence"):
            st.markdown(f"**Evidence:** {rec['evidence']}")
        if rec.get("mitigation"):
            st.markdown(f"**Mitigation:** {rec['mitigation']}")

    if auth.can(S.get("user"), "update_status"):
        cc = st.columns([1, 1])
        new = cc[0].selectbox("Set review status", STATUS_OPTIONS)
        if cc[1].button("Update status"):
            guard("update_status")
            db.update_status(int(sel), new)
            db.log_action(S["user"]["user_id"], f"alert {sel} -> {new}")
            st.rerun()


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #
def evaluation_page() -> None:
    guard("evaluate")
    st.header("Model Evaluation")
    st.caption("Benchmarks the rule engine against a labelled dataset (needs a 'label' column with "
               "both normal and attack rows). Metrics are computed honestly — no fabricated scores.")
    up = st.file_uploader("Labelled CSV", type=["csv"], key="eval_up")
    if not up:
        return
    clean, rejected, errors = validate.validate_csv(up.getvalue(), up.name)
    if errors:
        for e in errors:
            st.error(e)
        return
    try:
        res = evaluation.evaluate(clean)
    except evaluation.EvaluationError as e:
        st.error(str(e))
        return

    db.log_action(S["user"]["user_id"], f"evaluation {up.name}",
                  details=f"acc {res['accuracy']}% / {res['total']} rows")

    m = st.columns(4)
    m[0].metric("Accuracy", f"{res['accuracy']}%")
    m[1].metric("Precision", f"{res['precision']}%")
    m[2].metric("Recall", f"{res['recall']}%")
    m[3].metric("F1-score", f"{res['f1']}%")
    st.caption(f"Evaluated {res['total']} flows — {res['normal_count']} normal, {res['attack_count']} attack.")

    cm = res["confusion"]
    cdf = pd.DataFrame(
        [[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]],
        index=["Actual Normal", "Actual Attack"],
        columns=["Predicted Normal", "Predicted Attack"],
    )
    cfig = px.imshow(cdf, text_auto=True, color_continuous_scale="Blues",
                     title="Confusion matrix")
    cfig.update_layout(paper_bgcolor="rgba(0,0,0,0)", font_color=config.THEME["text_main"],
                       margin=dict(t=40, b=10, l=10, r=10), height=340, coloraxis_showscale=False)
    left, right = st.columns([1, 1])
    left.plotly_chart(cfig, use_container_width=True)
    with right:
        st.markdown("**Per-class detection rate**")
        for pc in res["per_class"]:
            st.markdown(f"- **{pc['label']}** — {pc['rate']}%  "
                        f"<span class='muted'>({pc['correct']}/{pc['total']})</span>",
                        unsafe_allow_html=True)

    with st.expander("Sample classifications (first 50 flows)"):
        st.dataframe(pd.DataFrame(res["samples"]), use_container_width=True, hide_index=True)


# --------------------------------------------------------------------------- #
# Reports
# --------------------------------------------------------------------------- #
def reports_page() -> None:
    guard("export")
    st.header("Reports")
    f = _filter_ui("r_")
    rows = db.get_alerts(f)
    if not rows:
        st.info("No matching alerts to export.")
        return
    df = pd.DataFrame(rows)
    st.dataframe(df.groupby(["severity", "review_status"]).size().reset_index(name="count"),
                 use_container_width=True, hide_index=True)
    uid = S["user"]["user_id"]
    c = st.columns(2)
    c[0].download_button("⬇ Download CSV", df.to_csv(index=False), "nids_alerts.csv", "text/csv",
                         on_click=db.log_action, args=(uid, "export CSV"), use_container_width=True)
    c[1].download_button("⬇ Download PDF", report_pdf.build_pdf(rows), "nids_alert_report.pdf",
                         "application/pdf", on_click=db.log_action, args=(uid, "export PDF"),
                         use_container_width=True)


# --------------------------------------------------------------------------- #
# Admin
# --------------------------------------------------------------------------- #
def admin_page() -> None:
    guard("admin")
    st.header("Administration")
    with st.expander("Create user", expanded=True):
        cols = st.columns(4)
        n = cols[0].text_input("Name", key="nu_n")
        e = cols[1].text_input("Email", key="nu_e")
        pw = cols[2].text_input("Temp password (min 8)", type="password", key="nu_p")
        r = cols[3].selectbox("Role", ["viewer", "analyst", "admin"], key="nu_r")
        if st.button("Create user", type="primary"):
            guard("admin")
            ok, msg = db.add_user(n, e, pw, r)
            db.log_action(S["user"]["user_id"], f"create user {e} ({r})",
                          outcome="success" if ok else "fail")
            (st.success if ok else st.error)(msg)

    for name, label in [("users", "Users"), ("datasets", "Datasets"),
                        ("detection_runs", "Detection runs"), ("audit_log", "Audit log")]:
        st.subheader(label)
        data = db.table(name)
        st.dataframe(pd.DataFrame(data) if data else pd.DataFrame(),
                     use_container_width=True, hide_index=True)


# --------------------------------------------------------------------------- #
# Router
# --------------------------------------------------------------------------- #
if "user" not in S:
    login_page()
    st.stop()

user = S["user"]
PAGES = [
    ("Dashboard", "dashboard", dashboard_page),
    ("Live Monitor", "live", live_monitor_page),
    ("Upload & Detect", "upload", upload_page),
    ("Alerts", "alerts", alerts_page),
    ("Evaluation", "evaluate", evaluation_page),
    ("Reports", "export", reports_page),
    ("Admin", "admin", admin_page),
]
visible = [(lbl, fn) for (lbl, perm, fn) in PAGES if auth.can(user, perm)]

st.sidebar.markdown('<div class="brand">🛡️ NIDS <span>Sentinel</span></div>', unsafe_allow_html=True)
st.sidebar.markdown(f"**{user['name']}** &nbsp;<span class='badge sev-Low'>{user['role']}</span>",
                    unsafe_allow_html=True)
st.sidebar.divider()
choice = st.sidebar.radio("Navigate", [lbl for lbl, _ in visible], label_visibility="collapsed")
st.sidebar.divider()
if st.sidebar.button("Log out", use_container_width=True):
    if S.get("live"):
        S["live"].finalize()
    S.clear()
    st.rerun()
st.sidebar.caption("Prototype · synthetic data only · alerts are indicators, not proof.")

dict(visible)[choice]()
