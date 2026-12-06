# 🛡️ NIDS Sentinel

**Team Nexus** — Shriya Sriram, Shaarvari Swaroop, Shrutha

A single-app **Network Intrusion Detection System** prototype: upload network
traffic (CSV) → validate → detect with a rule engine → triage alerts on a
dashboard, **or watch detections stream in live, record by record**.

> Prototype for learning on synthetic/approved data only. **Not production
> network defence, and an alert is an indicator — not proof that an attack
> occurred.**

This project merges two earlier builds, keeping the strongest parts of each:

| Kept from the **FastAPI** build | Kept from the **Streamlit** build |
| --- | --- |
| 8-rule detection engine with MITRE ATT&CK mapping, sliding windows & dedup | One-command Streamlit app that's trivial to run and demo |
| Model-evaluation module (accuracy / precision / recall / F1 + confusion matrix) | bcrypt password hashing |
| ReportLab PDF reports, UTC→IST timestamps | pandas-based, forgiving CSV loader (keep good rows, report bad ones) |
| RBAC role hierarchy (viewer < analyst < admin) + audit trail | pytest test suite & synthetic data generator |
| Dark "cyber" visual theme | — |

The rule engine processes traffic **one record at a time against stateful
sliding windows** — so the same engine powers both batch runs and the new
**Live Monitor**, where alerts appear in real time as the windows fill.

The ML classifier from the Streamlit build was intentionally dropped — this is
a rules-only, fully explainable engine.

---

## Setup

```bash
python -m venv venv && source venv/bin/activate     # Windows: venv\Scripts\activate
pip install -r requirements.txt
python data/generate_data.py                        # writes data/sample.csv etc.
streamlit run app.py
```

Demo logins (change before any real use):

- `admin@demo.com` / `admin123`
- `analyst@demo.com` / `analyst123`
- `viewer@demo.com` / `viewer123`

Reset everything by deleting `data/nids.db`.

## Tests

```bash
pytest
```

## Demo flow

1. **Analyst** → *Upload & Detect* → upload `data/sample.csv` (or `malformed.csv`
   to see rejected rows), then **Save dataset & run detection**.
2. **Live Monitor** → *Start* (uses the last upload or a fresh CSV), set the
   records/sec slider, and watch alerts stream in with counters ticking up.
   Pause / resume / stop at any time.
3. **Alerts** → filter, inspect an alert (MITRE technique, evidence, mitigation),
   and set a review status (New / Reviewed / Dismissed).
4. **Evaluation** → upload a labelled CSV (`data/sample.csv`) for honest
   accuracy / precision / recall / F1 and a confusion matrix.
5. **Reports** → download filtered alerts as CSV or a PDF report.
6. **Admin** → create users and view the audit log. Log in as **viewer** to
   confirm Upload / Evaluation / Reports / Admin are hidden *and* blocked
   server-side.

## Project structure

```text
nids-sentinel/
├── app.py                 # Streamlit UI: login, RBAC nav, all pages, live fragment
├── nids/
│   ├── config.py          # thresholds, RBAC map, IST helpers, theme palette
│   ├── db.py              # SQLite schema + helpers (rich alert schema, audit)
│   ├── auth.py            # bcrypt login + role hierarchy + can()
│   ├── validate.py        # CSV validation, column normaliser, typed parsing
│   ├── rule_engine.py     # the 8-rule stateful detection engine
│   ├── detection.py       # batch orchestration + persistence + audit
│   ├── evaluation.py      # metrics / confusion matrix (reuses the real engine)
│   ├── stream.py          # LiveStream — incremental replay for the Live Monitor
│   └── report_pdf.py      # ReportLab PDF report
├── data/generate_data.py  # synthetic normal + 4 attack patterns
├── tests/test_core.py     # pytest suite
└── requirements.txt
```

## CSV schema

Canonical columns: `timestamp, source_ip, destination_ip, source_port,
destination_port, protocol` (required) plus optional `packet_length, duration,
label`. Legacy headers from the older build (`src_ip, dst_ip, src_port,
dst_port, bytes`) are mapped automatically, so datasets from either project load
unchanged.

## Known limitations

Thresholds are hand-tuned for synthetic data; rules only (no ML); CSV only;
single-user SQLite. The Live Monitor replays a dataset at a chosen records/sec
rate rather than tapping a real network interface.
