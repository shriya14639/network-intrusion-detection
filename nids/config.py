"""
Central configuration for NIDS Sentinel.

Holds detection thresholds, file paths, the RBAC permission model, timezone
helpers and the UI colour palette. Everything that more than one module needs
to agree on lives here, so there is a single source of truth.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
from pathlib import Path

# --------------------------------------------------------------------------- #
# Paths
# --------------------------------------------------------------------------- #
BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
UPLOAD_DIR = DATA_DIR / "uploads"
DB_PATH = DATA_DIR / "nids.db"

DATA_DIR.mkdir(parents=True, exist_ok=True)
UPLOAD_DIR.mkdir(parents=True, exist_ok=True)

MAX_UPLOAD_MB = 10

# --------------------------------------------------------------------------- #
# Detection thresholds (ported from the FastAPI rule engine)
# --------------------------------------------------------------------------- #
@dataclass
class DetectionConfig:
    """Configurable detection thresholds and sliding-window settings."""

    rate_window_seconds: float = 5.0        # single-source DoS flood window
    rate_threshold: int = 10
    port_scan_window_seconds: float = 30.0  # vertical scan + horizontal sweep window
    port_scan_threshold: int = 4
    network_sweep_threshold: int = 5
    high_payload_bytes: int = 1500
    dns_payload_threshold: int = 512
    brute_force_window_seconds: float = 15.0
    brute_force_threshold: int = 5
    ddos_window_seconds: float = 5.0
    ddos_threshold: int = 10
    alert_cooldown_seconds: float = 5.0     # dedup cooldown per incident
    enable_deduplication: bool = True


RULE_VERSION = "rules-v2"

# --------------------------------------------------------------------------- #
# Canonical CSV schema
# --------------------------------------------------------------------------- #
# The rich engine works on these canonical columns. loader.normalize_columns()
# maps the older Streamlit-style headers (src_ip, dst_ip, bytes, ...) onto them,
# so datasets from *either* original project load without edits.
CANONICAL_COLUMNS = [
    "timestamp", "source_ip", "destination_ip",
    "source_port", "destination_port", "protocol",
    "packet_length", "duration",
]
REQUIRED_COLUMNS = {
    "timestamp", "source_ip", "destination_ip",
    "source_port", "destination_port", "protocol",
}
COLUMN_ALIASES = {
    "src_ip": "source_ip",
    "dst_ip": "destination_ip",
    "src_port": "source_port",
    "dst_port": "destination_port",
    "bytes": "packet_length",   # byte count is a reasonable stand-in for packet size
    "length": "packet_length",
    "proto": "protocol",
}

VALID_PROTOCOLS = {
    "TCP", "UDP", "ICMP", "IGMP", "GRE", "ESP", "AH",
    "SCTP", "HTTP", "HTTPS", "DNS", "SSH", "FTP",
}

# --------------------------------------------------------------------------- #
# RBAC — role hierarchy + per-action permissions
# --------------------------------------------------------------------------- #
# Role hierarchy (higher = more privilege), from the FastAPI project.
ROLE_ORDER = {"viewer": 0, "analyst": 1, "admin": 2}

# Action -> minimum permitted set of roles.
PERMISSIONS = {
    "dashboard":     {"viewer", "analyst", "admin"},
    "live":          {"viewer", "analyst", "admin"},
    "alerts":        {"viewer", "analyst", "admin"},
    "audit":         {"viewer", "analyst", "admin"},
    "upload":        {"analyst", "admin"},
    "run_detection": {"analyst", "admin"},
    "run_live":      {"analyst", "admin"},
    "update_status": {"analyst", "admin"},
    "evaluate":      {"analyst", "admin"},
    "export":        {"analyst", "admin"},
    "admin":         {"admin"},
}

DEFAULT_USERS = [
    ("Admin",   "admin@demo.com",   "admin"),
    ("Analyst", "analyst@demo.com", "analyst"),
    ("Viewer",  "viewer@demo.com",  "viewer"),
]

# --------------------------------------------------------------------------- #
# Timezone — store UTC, display IST (UTC+05:30)
# --------------------------------------------------------------------------- #
IST = timezone(timedelta(hours=5, minutes=30), name="IST")


def now_utc() -> datetime:
    return datetime.now(timezone.utc)


def to_ist_str(dt, suffix: str = " IST") -> str:
    """Format a datetime (naive treated as UTC) as DD-MM-YYYY HH:MM:SS IST."""
    if dt is None:
        return "—"
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt.replace(" ", "T"))
        except ValueError:
            return dt
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(IST).strftime("%d-%m-%Y %H:%M:%S") + suffix


# --------------------------------------------------------------------------- #
# UI palette (carried over from the SPA's dark cyber theme)
# --------------------------------------------------------------------------- #
THEME = {
    "bg_dark": "#0a0e17",
    "bg_card": "#121927",
    "bg_card_hover": "#172134",
    "bg_input": "#1a2336",
    "border": "#202d44",
    "text_main": "#f1f5f9",
    "text_muted": "#94a3b8",
    "primary": "#38bdf8",
    "primary_hover": "#0ea5e9",
    "danger": "#f43f5e",
    "warning": "#fbbf24",
    "success": "#10b981",
}

# One consistent severity colour across every chart, badge and the PDF.
SEVERITY_COLORS = {
    "High": "#f43f5e",
    "Medium": "#fbbf24",
    "Low": "#38bdf8",
}
SEVERITY_ORDER = ["High", "Medium", "Low"]
STATUS_OPTIONS = ["New", "Reviewed", "Dismissed"]
