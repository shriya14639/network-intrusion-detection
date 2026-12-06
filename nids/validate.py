"""
CSV ingestion: validation + column normalisation + typed parsing.

Combines the best of both projects:
  * the FastAPI validator's strict per-field checks (IP/port/protocol/timestamp)
    and clear per-row error reasons, and
  * the Streamlit project's pandas-based, forgiving loader that keeps the good
    rows and reports the bad ones instead of rejecting the whole file.

A column normaliser bridges the two original schemas, so a CSV from *either*
project loads unchanged: `src_ip/dst_ip/src_port/dst_port/bytes` are mapped onto
the canonical `source_ip/destination_ip/source_port/destination_port/packet_length`.
"""

from __future__ import annotations

import io
import ipaddress
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

from nids import config


def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df.columns = [str(c).strip().lower() for c in df.columns]
    df = df.rename(columns={a: b for a, b in config.COLUMN_ALIASES.items() if a in df.columns})
    if "packet_length" not in df.columns and "packets" in df.columns:
        # last resort: nothing byte-like present, fall back to packet count
        df = df.rename(columns={"packets": "packet_length"})
    return df


def _valid_ip(x: Any) -> bool:
    try:
        ipaddress.ip_address(str(x).strip())
        return True
    except ValueError:
        return False


def _parse_ts(raw: Any) -> Optional[datetime]:
    s = str(raw).strip()
    if not s:
        return None
    try:
        return datetime.fromisoformat(s.replace(" ", "T"))
    except ValueError:
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S", "%Y-%m-%d"):
            try:
                return datetime.strptime(s, fmt)
            except ValueError:
                continue
    return None


def validate_csv(
    raw: bytes, filename: str = "upload.csv", max_mb: int = config.MAX_UPLOAD_MB
) -> Tuple[Optional[List[Dict[str, Any]]], List[Dict[str, Any]], List[str]]:
    """
    Validate and parse a network-traffic CSV.

    Returns (clean_records, rejected_rows, errors):
      * clean_records  — list of typed dicts ready for the rule engine
                         (None if the file as a whole is unusable)
      * rejected_rows  — list of dicts for malformed rows, with a reject_reason
      * errors         — file-level errors (empty list if the file is usable)
    """
    if not filename.lower().endswith(".csv"):
        return None, [], ["File must be a .csv file."]
    if not raw or not raw.strip():
        return None, [], ["File is empty."]
    if len(raw) > max_mb * 1024 * 1024:
        return None, [], [f"File exceeds {max_mb} MB limit."]

    try:
        df = pd.read_csv(io.BytesIO(raw), engine="python", on_bad_lines="skip", dtype=str)
    except Exception as e:  # noqa: BLE001 - surface any parse failure to the UI
        return None, [], [f"Could not parse CSV: {e}"]

    df = normalize_columns(df)

    missing = [c for c in config.REQUIRED_COLUMNS if c not in df.columns]
    if missing:
        return None, [], [f"Missing required columns: {', '.join(sorted(missing))}"]

    has_label = "label" in df.columns
    has_packet = "packet_length" in df.columns
    has_duration = "duration" in df.columns

    clean: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []

    for _, r in df.iterrows():
        reasons: List[str] = []

        ts = _parse_ts(r.get("timestamp"))
        if ts is None:
            reasons.append("invalid timestamp")

        src_ip = str(r.get("source_ip", "")).strip()
        dst_ip = str(r.get("destination_ip", "")).strip()
        if not _valid_ip(src_ip):
            reasons.append("invalid source_ip")
        if not _valid_ip(dst_ip):
            reasons.append("invalid destination_ip")

        def _port(col: str) -> Optional[int]:
            v = str(r.get(col, "")).strip()
            if v == "" or v.lower() == "nan":
                return None
            try:
                p = int(float(v))
            except ValueError:
                reasons.append(f"invalid {col}")
                return None
            if not (0 <= p <= 65535):
                reasons.append(f"{col} out of range")
                return None
            return p

        src_port = _port("source_port")
        dst_port = _port("destination_port")

        proto = str(r.get("protocol", "")).strip().upper()
        if not proto or proto == "NAN":
            reasons.append("missing protocol")

        packet_len = 0
        if has_packet:
            pv = str(r.get("packet_length", "")).strip()
            if pv and pv.lower() != "nan":
                try:
                    packet_len = int(float(pv))
                    if packet_len < 0:
                        reasons.append("negative packet_length")
                except ValueError:
                    reasons.append("invalid packet_length")

        duration = 0.0
        if has_duration:
            dv = str(r.get("duration", "")).strip()
            if dv and dv.lower() != "nan":
                try:
                    duration = float(dv)
                    if duration < 0:
                        reasons.append("negative duration")
                except ValueError:
                    reasons.append("invalid duration")

        if reasons:
            row_out = {k: r.get(k) for k in config.CANONICAL_COLUMNS if k in df.columns}
            row_out["reject_reason"] = "; ".join(reasons)
            rejected.append(row_out)
            continue

        rec: Dict[str, Any] = {
            "timestamp": ts,
            "source_ip": src_ip,
            "destination_ip": dst_ip,
            "source_port": src_port,
            "destination_port": dst_port,
            "protocol": proto,
            "packet_length": packet_len,
            "duration": duration,
        }
        if has_label:
            rec["label"] = str(r.get("label", "")).strip()
        clean.append(rec)

    if not clean:
        return None, rejected, ["No valid rows found in file. All rows were malformed."]

    # Chronological order is required for the sliding-window rules.
    clean.sort(key=lambda x: x["timestamp"])
    return clean, rejected, []
