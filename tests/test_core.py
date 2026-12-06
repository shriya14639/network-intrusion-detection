"""Core test suite for NIDS Sentinel. Run: pytest"""

import sys
from datetime import datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from nids import validate, evaluation, auth  # noqa: E402
from nids.config import DetectionConfig  # noqa: E402
from nids.rule_engine import RuleBasedDetector  # noqa: E402


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def csv_bytes(rows, header):
    lines = [",".join(header)]
    for r in rows:
        lines.append(",".join(str(r[h]) for h in header))
    return ("\n".join(lines)).encode()


CANON_HEADER = ["timestamp", "source_ip", "destination_ip", "source_port",
                "destination_port", "protocol", "packet_length", "duration", "label"]


def canon_row(ts, s, d, sp, dp, proto="TCP", plen=200, dur=0.1, label="Normal"):
    return {"timestamp": ts, "source_ip": s, "destination_ip": d, "source_port": sp,
            "destination_port": dp, "protocol": proto, "packet_length": plen,
            "duration": dur, "label": label}


def rec(ts, s, d, sp, dp, proto="TCP", plen=200, dur=0.1, label=None):
    r = {"timestamp": ts, "source_ip": s, "destination_ip": d, "source_port": sp,
         "destination_port": dp, "protocol": proto, "packet_length": plen, "duration": dur}
    if label is not None:
        r["label"] = label
    return r


# --------------------------------------------------------------------------- #
# Validation
# --------------------------------------------------------------------------- #
def test_validate_good_file():
    rows = [canon_row(f"2026-11-01 08:00:0{i}", "192.168.1.5", "8.8.8.8", 51000 + i, 443)
            for i in range(5)]
    clean, rejected, errors = validate.validate_csv(csv_bytes(rows, CANON_HEADER), "s.csv")
    assert not errors and len(clean) == 5 and not rejected
    assert clean[0]["protocol"] == "TCP" and clean[0]["destination_port"] == 443


def test_validate_legacy_aliases():
    # old Streamlit-style headers should normalise onto the canonical schema
    header = ["timestamp", "src_ip", "dst_ip", "protocol", "src_port", "dst_port", "bytes", "duration"]
    rows = [{"timestamp": "2026-11-01 08:00:01", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
             "protocol": "udp", "src_port": 5000, "dst_port": 53, "bytes": 120, "duration": 0.2}]
    clean, rejected, errors = validate.validate_csv(csv_bytes(rows, header), "legacy.csv")
    assert not errors and len(clean) == 1
    assert clean[0]["source_ip"] == "10.0.0.1" and clean[0]["packet_length"] == 120


def test_validate_rejects_bad_rows():
    rows = [canon_row("2026-11-01 08:00:01", "192.168.1.5", "8.8.8.8", 51000, 443),
            canon_row("2026-11-01 08:00:02", "999.1.1.1", "8.8.8.8", 51000, 443),      # bad ip
            canon_row("2026-11-01 08:00:03", "192.168.1.5", "8.8.8.8", 51000, 70000)]  # bad port
    clean, rejected, errors = validate.validate_csv(csv_bytes(rows, CANON_HEADER), "x.csv")
    assert not errors and len(clean) == 1 and len(rejected) == 2


def test_validate_file_level_errors():
    assert validate.validate_csv(b"", "a.csv")[2]
    assert validate.validate_csv(b"abc", "a.txt")[2]            # wrong extension
    assert validate.validate_csv(b"x" * (2 * 1024 * 1024), "a.csv", max_mb=1)[2]


# --------------------------------------------------------------------------- #
# Rule engine
# --------------------------------------------------------------------------- #
def test_rules_detect_portscan_and_bruteforce():
    t = datetime(2026, 11, 1, 8, 0, 0)
    records = []
    # vertical port scan: one src probes many ports fast
    for i, p in enumerate([21, 22, 23, 80, 135, 139, 443, 445]):
        records.append(rec(t + timedelta(seconds=i * 0.1), "203.0.113.9", "192.168.1.50", 40000 + i, p))
    # brute force: 6 hits on port 22 within window from a different source
    for i in range(6):
        records.append(rec(t + timedelta(minutes=5, seconds=i), "203.0.113.7", "192.168.1.11", 50000 + i, 22))
    records.sort(key=lambda r: r["timestamp"])
    alerts = RuleBasedDetector().run(records)
    types = " ".join(a["attack_type"] for a in alerts)
    assert "Port Scan" in types
    assert any("Brute Force" in a["attack_type"] for a in alerts)
    assert all(0 < a["confidence"] <= 0.99 for a in alerts)


def test_rules_quiet_on_benign():
    t = datetime(2026, 11, 1, 8, 0, 0)
    records = [rec(t + timedelta(minutes=i), "192.168.1.5", "8.8.8.8", 51000 + i, 443, plen=300)
               for i in range(5)]
    assert RuleBasedDetector().run(records) == []


def test_dns_tunnelling_detected():
    t = datetime(2026, 11, 1, 8, 0, 0)
    records = [rec(t, "192.168.1.5", "8.8.8.8", 51000, 53, proto="UDP", plen=1200)]
    alerts = RuleBasedDetector().run(records)
    assert alerts and "DNS Tunneling" in alerts[0]["attack_type"]


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #
def test_evaluation_metrics():
    t = datetime(2026, 11, 1, 8, 0, 0)
    records = []
    for i in range(10):  # normal
        records.append(rec(t + timedelta(minutes=i), "192.168.1.5", "8.8.8.8", 51000 + i, 443,
                           plen=300, label="Normal"))
    for i, p in enumerate([21, 22, 23, 80, 135, 139, 443, 445]):  # port scan -> attack
        records.append(rec(t + timedelta(hours=1, seconds=i * 0.1), "203.0.113.9", "192.168.1.50",
                           40000 + i, p, label="PortScan"))
    res = evaluation.evaluate(records)
    assert res["total"] == 18
    assert res["recall"] > 0 and 0 <= res["accuracy"] <= 100
    assert res["confusion"]["tp"] + res["confusion"]["fn"] == res["attack_count"]


def test_evaluation_rejects_unlabelled():
    t = datetime(2026, 11, 1, 8, 0, 0)
    records = [rec(t, "192.168.1.5", "8.8.8.8", 51000, 443)]  # no label key
    with pytest.raises(evaluation.EvaluationError):
        evaluation.evaluate(records)


# --------------------------------------------------------------------------- #
# DB-backed: auth, PDF, live streaming (use a temp database)
# --------------------------------------------------------------------------- #
@pytest.fixture()
def fresh_db(tmp_path, monkeypatch):
    import nids.config as cfg
    import nids.db as db
    monkeypatch.setattr(cfg, "DB_PATH", tmp_path / "t.db")
    monkeypatch.setattr(db.config, "DB_PATH", tmp_path / "t.db")
    db.init_db()
    return db


def test_auth_and_rbac(fresh_db):
    admin = auth.login("admin@demo.com", "admin123")
    viewer = auth.login("viewer@demo.com", "viewer123")
    assert admin and admin["role"] == "admin"
    assert auth.login("admin@demo.com", "wrong") is None
    assert auth.can(admin, "admin") and not auth.can(viewer, "admin")
    assert auth.can(viewer, "dashboard")
    assert auth.role_at_least(admin, "analyst") and not auth.role_at_least(viewer, "analyst")


def test_add_user_rules(fresh_db):
    assert fresh_db.add_user("Z", "z@demo.com", "longenough1", "viewer")[0]
    assert not fresh_db.add_user("Z", "z@demo.com", "longenough1", "viewer")[0]   # duplicate
    assert not fresh_db.add_user("Q", "q@demo.com", "short", "viewer")[0]         # weak pw
    assert not fresh_db.add_user("Q", "q@demo.com", "longenough1", "root")[0]     # bad role


def test_pdf_export(fresh_db):
    import nids.report_pdf as report_pdf
    alerts = [{"timestamp": "2026-11-01T08:00:00", "severity": "High", "review_status": "New",
               "source_ip": "203.0.113.9", "destination_ip": "192.168.1.50",
               "destination_port": 22, "protocol": "TCP", "attack_type": "Brute Force (SSH)",
               "confidence": 0.95}]
    pdf = report_pdf.build_pdf(alerts)
    assert pdf[:4] == b"%PDF"


def test_live_stream_matches_batch(fresh_db):
    from nids.stream import LiveStream
    t = datetime(2026, 11, 1, 8, 0, 0)
    records = []
    for i, p in enumerate([21, 22, 23, 80, 135, 139, 443, 445]):
        records.append(rec(t + timedelta(seconds=i * 0.1), "203.0.113.9", "192.168.1.50", 40000 + i, p))
    records.sort(key=lambda r: r["timestamp"])

    ls = LiveStream(records, dataset_id=None, user_id=None, config=DetectionConfig())
    while not ls.done:
        ls.step(3)
    # streaming the same records yields the same alert count as a one-shot batch run
    batch = RuleBasedDetector().run(records)
    assert ls.alert_count == len(batch)
    assert fresh_db.summary()["total_alerts"] == ls.alert_count
