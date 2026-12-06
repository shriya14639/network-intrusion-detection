"""
Rule-based Network Intrusion Detection engine.

Ported from the FastAPI project's rule engine — the richest piece of either
codebase — but decoupled from SQLAlchemy: alerts are returned as plain dicts
so the Streamlit app can persist them through the raw-sqlite layer and show
them live.

The engine is *stateful and incremental*: `evaluate_record` processes one
normalised record at a time against sliding-window state held in a
`DetectorState`. That is exactly what both batch detection and the live
streaming monitor need — the monitor simply keeps one DetectorState alive
across ticks and feeds records in as they arrive.

Detections:
  1. Protocol/socket anomalies (Land attack, reserved port 0)
  2. Sensitive / backdoor service access (25+ watch-listed ports, MITRE-mapped)
  3. Brute-force authentication (repeated hits on auth ports)
  4. Suspicious payload / DNS tunnelling (oversized packets, oversized DNS)
  5. Single-source connection flood / DoS
  6. Distributed denial of service (target flood from 3+ sources)
  7. Vertical port scan (many ports on one host)
  8. Horizontal network sweep (one source, many hosts)
Overlapping hits on the same record are consolidated into one alert carrying
the highest severity, with per-incident dedup cooldown to suppress noise.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Dict, List, Optional, Set, Tuple

from nids.config import DetectionConfig

# --------------------------------------------------------------------------- #
# Port intelligence
# --------------------------------------------------------------------------- #
_REMOTE_SERVICE_PORTS: Set[int] = {21, 22, 23, 135, 139, 445, 3389, 5900}
_C2_PORTS: Set[int] = {4444, 6667}


def _mitre_for_sensitive_port(dst_port: int) -> Tuple[str, str, str]:
    if dst_port in _REMOTE_SERVICE_PORTS:
        return ("T1021", "Remote Services", "Lateral Movement")
    if dst_port in _C2_PORTS:
        return ("T1071", "Application Layer Protocol", "Command and Control")
    return ("T1046", "Network Service Discovery", "Discovery")


# port -> (service, baseline severity, description)
ATTACK_PORTS: Dict[int, Tuple[str, str, str]] = {
    21: ("FTP", "Medium", "Unencrypted file transfer service, commonly targeted for credential stuffing."),
    22: ("SSH", "Medium", "Remote administration service, primary target for automated credential brute-force."),
    23: ("Telnet", "High", "Legacy unencrypted protocol, critical target for eavesdropping and remote exploits."),
    25: ("SMTP", "Low", "Simple Mail Transfer Protocol, targeted for spam relay and email reconnaissance."),
    69: ("TFTP", "High", "Trivial File Transfer Protocol, unauthenticated and commonly exploited for firmware compromise."),
    110: ("POP3", "Low", "Unencrypted POP3 email retrieval, vulnerable to cleartext credential interception."),
    135: ("RPC", "Medium", "Windows RPC endpoint mapper, frequent vector for reconnaissance and buffer overflows."),
    139: ("NetBIOS", "Medium", "NetBIOS session service, commonly probed for unauthorized share enumeration."),
    161: ("SNMP", "Medium", "Simple Network Management Protocol, probed for public community strings."),
    389: ("LDAP", "Medium", "Lightweight Directory Access Protocol, targeted for active directory reconnaissance."),
    445: ("SMB", "High", "Server Message Block, high-risk vector for worm propagation (e.g., EternalBlue)."),
    1433: ("MSSQL", "High", "Microsoft SQL Server, frequent target for brute force and direct database intrusion."),
    1521: ("Oracle DB", "High", "Oracle Database listener, frequent target for unauthorized database intrusions."),
    2049: ("NFS", "Medium", "Network File System, probed for unauthenticated share mounts and data leakage."),
    3306: ("MySQL", "Medium", "MySQL database port, targeted for unauthorized database access."),
    3389: ("RDP", "High", "Remote Desktop Protocol, prime target for brute-force and unauthorized remote desktop access."),
    4444: ("Metasploit Listener", "High", "Default Metasploit payload listener, indicative of an active reverse shell / backdoor."),
    5432: ("PostgreSQL", "Medium", "PostgreSQL database port, targeted for unauthorized database access."),
    5900: ("VNC", "High", "Virtual Network Computing remote frame buffer, targeted for remote screen hijack."),
    6379: ("Redis", "High", "In-memory datastore, frequently targeted by automated cryptominers when unauthenticated."),
    6667: ("IRC", "Medium", "Internet Relay Chat, historically used for botnet command-and-control (C2)."),
    8080: ("HTTP-Alt / Proxy", "Low", "Alternative HTTP web service, frequently scanned for unpatched admin consoles."),
    9200: ("Elasticsearch", "High", "Elasticsearch REST API, frequently targeted for unauthenticated data exfiltration."),
    27017: ("MongoDB", "High", "MongoDB database port, targeted for unauthenticated access and automated ransomware."),
}

AUTH_PORTS: Set[int] = {21, 22, 23, 110, 143, 389, 1433, 1521, 3306, 3389, 5432, 5900}

_SEVERITY_RANK = {"Low": 1, "Medium": 2, "High": 3, "Critical": 4}


# --------------------------------------------------------------------------- #
# Sliding-window state
# --------------------------------------------------------------------------- #
@dataclass
class DetectorState:
    """Mutable sliding-window state shared across sequential records (batch or live)."""

    src_timestamps: Dict[str, List[datetime]] = field(default_factory=lambda: defaultdict(list))
    dst_traffic_history: Dict[str, List[Tuple[datetime, str]]] = field(default_factory=lambda: defaultdict(list))
    vertical_port_history: Dict[Tuple[str, str], List[Tuple[datetime, int]]] = field(default_factory=lambda: defaultdict(list))
    horizontal_sweep_history: Dict[str, List[Tuple[datetime, str]]] = field(default_factory=lambda: defaultdict(list))
    brute_force_history: Dict[Tuple[str, str, int], List[datetime]] = field(default_factory=lambda: defaultdict(list))
    last_alert_time: Dict[Tuple, datetime] = field(default_factory=dict)


class RuleBasedDetector:
    def __init__(self, config: Optional[DetectionConfig] = None):
        self.config = config or DetectionConfig()

    # --------------------------------------------------------------------- #
    # Batch entry point
    # --------------------------------------------------------------------- #
    def run(self, records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Evaluate a chronologically-sorted list of normalised records."""
        state = DetectorState()
        alerts: List[Dict[str, Any]] = []
        for row in records:
            alert = self.evaluate_record(row, state)
            if alert is not None:
                alerts.append(alert)
        return alerts

    # --------------------------------------------------------------------- #
    # Single-record evaluation (used by batch AND live monitor)
    # --------------------------------------------------------------------- #
    def evaluate_record(self, row: Dict[str, Any], state: DetectorState) -> Optional[Dict[str, Any]]:
        cfg = self.config
        matched: List[Dict[str, Any]] = []

        ts: datetime = row["timestamp"]
        src_ip: str = row["source_ip"]
        dst_ip: str = row["destination_ip"]
        src_port: Optional[int] = row["source_port"]
        dst_port: Optional[int] = row["destination_port"]
        protocol: str = row["protocol"]
        packet_len: int = row["packet_length"]

        # Rule 1 — Land attack / reserved port 0
        if src_ip and dst_ip and src_ip == dst_ip and src_port is not None and src_port == dst_port:
            matched.append({
                "rule": "Land Attack Anomaly",
                "attack_type": "Denial of Service (Land Attack)",
                "severity": "High", "confidence": 0.98,
                "reason": f"Land Attack detected: identical source and destination socket ({src_ip}:{src_port}).",
                "evidence": f"Condition: src_ip==dst_ip ({src_ip}) and src_port==dst_port ({src_port})",
                "mitre_id": "T1499", "mitre_name": "Endpoint Denial of Service", "mitre_tactic": "Impact",
                "mitigation": f"Drop spoofed self-addressed packets from {src_ip} at the firewall ACL and enable uRPF.",
                "incident_key": ("land_attack", src_ip, src_port),
            })
        elif dst_port == 0 or src_port == 0:
            matched.append({
                "rule": "Port 0 Anomaly",
                "attack_type": "Reconnaissance (Invalid Port 0)",
                "severity": "Medium", "confidence": 0.85,
                "reason": "Reserved port 0 detected. Often used in OS fingerprinting and firewall evasion.",
                "evidence": f"Observed reserved port 0 (src_port={src_port}, dst_port={dst_port})",
                "mitre_id": "T1046", "mitre_name": "Network Service Discovery", "mitre_tactic": "Discovery",
                "mitigation": f"Block port 0 at the perimeter/host firewall and inspect host {src_ip} for raw-socket scanners.",
                "incident_key": ("port_zero", src_ip, dst_ip),
            })

        # Rule 2 — Sensitive / backdoor service access
        if dst_port in ATTACK_PORTS:
            service, sev, desc = ATTACK_PORTS[dst_port]
            mid, mname, mtac = _mitre_for_sensitive_port(dst_port)
            matched.append({
                "rule": f"Sensitive Service Watchlist ({service})",
                "attack_type": f"Suspicious Access ({service})",
                "severity": sev, "confidence": 0.85,
                "reason": f"Connection targeting sensitive service {service} on port {dst_port}. {desc}",
                "evidence": f"dst_port={dst_port} ({service}) in sensitive watchlist (baseline severity={sev})",
                "mitre_id": mid, "mitre_name": mname, "mitre_tactic": mtac,
                "mitigation": f"Verify whether {src_ip} is authorized to reach {service} on {dst_ip}:{dst_port}; restrict via allow-list/VPN.",
                "incident_key": ("attack_port", src_ip, dst_ip, dst_port),
            })

        # Rule 3 — Brute force authentication
        if dst_port is not None and dst_port in AUTH_PORTS:
            key = (src_ip, dst_ip, dst_port)
            hist = state.brute_force_history[key]
            hist.append(ts)
            state.brute_force_history[key] = [t for t in hist if (ts - t).total_seconds() <= cfg.brute_force_window_seconds]
            attempts = len(state.brute_force_history[key])
            if attempts >= cfg.brute_force_threshold:
                service = ATTACK_PORTS.get(dst_port, (f"Port {dst_port}", "", ""))[0]
                matched.append({
                    "rule": "Brute Force Attack",
                    "attack_type": f"Brute Force ({service})",
                    "severity": "High", "confidence": 0.95,
                    "reason": (f"Brute force credential attack: {attempts} attempts against {service} on "
                               f"{dst_ip}:{dst_port} from {src_ip} within {cfg.brute_force_window_seconds:.1f}s "
                               f"(threshold: {cfg.brute_force_threshold})."),
                    "evidence": f"{attempts} auth attempts in {cfg.brute_force_window_seconds:.1f}s (>= {cfg.brute_force_threshold}) on {service}",
                    "mitre_id": "T1110", "mitre_name": "Brute Force", "mitre_tactic": "Credential Access",
                    "mitigation": f"Block {src_ip}, enforce fail2ban/account lockout on {dst_ip}:{dst_port}, and audit auth logs.",
                    "incident_key": ("brute_force", src_ip, dst_ip, dst_port),
                })

        # Rule 4 — Suspicious payload / DNS tunnelling
        is_dns = (dst_port == 53 or src_port == 53 or protocol == "UDP")
        if is_dns and packet_len > cfg.dns_payload_threshold:
            matched.append({
                "rule": "DNS Tunneling Anomaly",
                "attack_type": "DNS Tunneling / Data Exfiltration",
                "severity": "High", "confidence": 0.92,
                "reason": (f"Oversized DNS query/response ({packet_len} bytes > {cfg.dns_payload_threshold}B). "
                           "Indicative of DNS data tunnelling or C2."),
                "evidence": f"packet_length={packet_len}B on {protocol} port {dst_port} (> {cfg.dns_payload_threshold}B)",
                "mitre_id": "T1071.004", "mitre_name": "Application Layer Protocol: DNS", "mitre_tactic": "Command and Control",
                "mitigation": f"Inspect DNS logs for high-entropy subdomains/TXT from {src_ip}; block direct outbound port 53 except resolvers.",
                "incident_key": ("dns_tunnel", src_ip, dst_ip),
            })
        elif packet_len > cfg.high_payload_bytes:
            matched.append({
                "rule": "High Payload Anomaly",
                "attack_type": "Payload Volume Anomaly",
                "severity": "Medium", "confidence": 0.80,
                "reason": (f"Abnormally large payload ({packet_len} bytes > {cfg.high_payload_bytes}B). "
                           "Potential data exfiltration or buffer-overflow payload."),
                "evidence": f"packet_length={packet_len}B (> {cfg.high_payload_bytes}B)",
                "mitre_id": "T1048", "mitre_name": "Exfiltration Over Alternative Protocol", "mitre_tactic": "Exfiltration",
                "mitigation": f"Review outbound volume between {src_ip} and {dst_ip}:{dst_port}; check DLP/proxy logs.",
                "incident_key": ("high_payload", src_ip, dst_ip),
            })

        # Rule 5 — Single-source connection flood / DoS
        state.src_timestamps[src_ip].append(ts)
        state.src_timestamps[src_ip] = [t for t in state.src_timestamps[src_ip]
                                        if (ts - t).total_seconds() <= cfg.rate_window_seconds]
        conns = len(state.src_timestamps[src_ip])
        if conns >= cfg.rate_threshold:
            matched.append({
                "rule": "Connection Flood",
                "attack_type": "Denial of Service (DoS / Flood)",
                "severity": "High", "confidence": 0.92,
                "reason": (f"Connection flood: {conns} requests from {src_ip} within "
                           f"{cfg.rate_window_seconds:.1f}s (threshold: {cfg.rate_threshold})."),
                "evidence": f"{conns} connections from {src_ip} in {cfg.rate_window_seconds:.1f}s (>= {cfg.rate_threshold})",
                "mitre_id": "T1498", "mitre_name": "Network Denial of Service", "mitre_tactic": "Impact",
                "mitigation": f"Apply per-IP rate-limiting or a temporary firewall block on {src_ip}; enable SYN cookies.",
                "incident_key": ("flood", src_ip),
            })

        # Rule 6 — DDoS target flood
        if dst_ip:
            state.dst_traffic_history[dst_ip].append((ts, src_ip))
            state.dst_traffic_history[dst_ip] = [(t, s) for (t, s) in state.dst_traffic_history[dst_ip]
                                                 if (ts - t).total_seconds() <= cfg.ddos_window_seconds]
            inbound = len(state.dst_traffic_history[dst_ip])
            senders = {s for (_, s) in state.dst_traffic_history[dst_ip]}
            if inbound >= cfg.ddos_threshold and len(senders) >= 3:
                matched.append({
                    "rule": "DDoS Target Flood",
                    "attack_type": "Distributed Denial of Service (DDoS)",
                    "severity": "High", "confidence": 0.95,
                    "reason": (f"DDoS target flood: {inbound} inbound connections to {dst_ip} from "
                               f"{len(senders)} distinct sources within {cfg.ddos_window_seconds:.1f}s."),
                    "evidence": f"{inbound} conns from {len(senders)} unique IPs to {dst_ip} in {cfg.ddos_window_seconds:.1f}s (>= {cfg.ddos_threshold} & >= 3 IPs)",
                    "mitre_id": "T1498.001", "mitre_name": "Network DoS: Direct Network Flood", "mitre_tactic": "Impact",
                    "mitigation": f"Enable upstream DDoS mitigation for {dst_ip}, activate SYN proxy, and filter participating source IPs.",
                    "incident_key": ("ddos", dst_ip),
                })

        # Rule 7 — Vertical port scan
        if dst_port is not None:
            pair = (src_ip, dst_ip)
            state.vertical_port_history[pair].append((ts, dst_port))
            state.vertical_port_history[pair] = [(t, p) for (t, p) in state.vertical_port_history[pair]
                                                 if (ts - t).total_seconds() <= cfg.port_scan_window_seconds]
            ports = {p for (_, p) in state.vertical_port_history[pair]}
            if len(ports) >= cfg.port_scan_threshold:
                sample = ", ".join(str(p) for p in sorted(ports)[:8])
                matched.append({
                    "rule": "Vertical Port Scan",
                    "attack_type": "Reconnaissance (Port Scan)",
                    "severity": "High", "confidence": 0.95,
                    "reason": (f"Vertical port scan: {src_ip} probed {len(ports)} distinct ports on "
                               f"{dst_ip} within {cfg.port_scan_window_seconds:.1f}s."),
                    "evidence": f"{len(ports)} distinct ports on {dst_ip} in {cfg.port_scan_window_seconds:.1f}s (>= {cfg.port_scan_threshold}); sample: [{sample}]",
                    "mitre_id": "T1046", "mitre_name": "Network Service Discovery", "mitre_tactic": "Discovery",
                    "mitigation": f"Confirm whether {src_ip} is an authorized scanner; otherwise block it and audit exposed ports on {dst_ip}.",
                    "incident_key": ("port_scan", src_ip, dst_ip),
                })

        # Rule 8 — Horizontal network sweep
        if dst_ip:
            state.horizontal_sweep_history[src_ip].append((ts, dst_ip))
            state.horizontal_sweep_history[src_ip] = [(t, d) for (t, d) in state.horizontal_sweep_history[src_ip]
                                                      if (ts - t).total_seconds() <= cfg.port_scan_window_seconds]
            targets = {d for (_, d) in state.horizontal_sweep_history[src_ip]}
            if len(targets) >= cfg.network_sweep_threshold:
                matched.append({
                    "rule": "Horizontal Network Sweep",
                    "attack_type": "Reconnaissance (Host Sweep)",
                    "severity": "Medium", "confidence": 0.88,
                    "reason": (f"Horizontal network sweep: {src_ip} probed {len(targets)} distinct hosts "
                               f"within {cfg.port_scan_window_seconds:.1f}s."),
                    "evidence": f"{len(targets)} distinct destination IPs from {src_ip} in {cfg.port_scan_window_seconds:.1f}s (>= {cfg.network_sweep_threshold})",
                    "mitre_id": "T1046", "mitre_name": "Network Service Discovery", "mitre_tactic": "Discovery",
                    "mitigation": f"Isolate and scan {src_ip} for lateral reconnaissance/worm activity; review internal segmentation.",
                    "incident_key": ("network_sweep", src_ip),
                })

        # Dedup + consolidation
        if not matched:
            return None

        kept = []
        for rule in matched:
            ik = rule.get("incident_key")
            if cfg.enable_deduplication and ik is not None:
                last = state.last_alert_time.get(ik)
                if last and (ts - last).total_seconds() < cfg.alert_cooldown_seconds:
                    continue
                state.last_alert_time[ik] = ts
            kept.append(rule)

        if not kept:
            return None
        return self._build_alert(row, kept)

    # --------------------------------------------------------------------- #
    def _build_alert(self, row: Dict[str, Any], matched: List[Dict[str, Any]]) -> Dict[str, Any]:
        ordered = sorted(matched, key=lambda m: (_SEVERITY_RANK.get(m["severity"], 1), m["confidence"]), reverse=True)
        primary = ordered[0]
        rule_names: List[str] = []
        for m in ordered:
            if m["rule"] not in rule_names:
                rule_names.append(m["rule"])
        mitigations: List[str] = []
        for m in ordered:
            mit = m.get("mitigation")
            if mit and mit not in mitigations:
                mitigations.append(mit)
        return {
            "timestamp": row["timestamp"].isoformat(timespec="seconds"),
            "source_ip": row["source_ip"],
            "destination_ip": row["destination_ip"],
            "source_port": row["source_port"],
            "destination_port": row["destination_port"],
            "protocol": row["protocol"],
            "attack_type": primary["attack_type"],
            "severity": primary["severity"],
            "confidence": round(max(m["confidence"] for m in matched), 2),
            "rule_name": " + ".join(rule_names),
            "mitre_id": primary.get("mitre_id"),
            "mitre_name": primary.get("mitre_name"),
            "mitre_tactic": primary.get("mitre_tactic"),
            "evidence": " | ".join(m["evidence"] for m in matched if m.get("evidence")) or None,
            "mitigation": " ".join(mitigations) or None,
            "description": " | ".join(m["reason"] for m in matched),
            "payload_preview": f"Packet Size: {row['packet_length']}B, Duration: {row['duration']}s",
        }
