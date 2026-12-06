"""
Executive PDF report (ReportLab).

Takes a list of alert dicts (as returned by db.get_alerts) and renders a
multi-page landscape report: summary metadata, a severity x review-status
breakdown, and the top incidents by confidence. Timestamps are shown in IST.
"""

from __future__ import annotations

import io
from datetime import datetime
from typing import Any, Dict, List

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from nids.config import SEVERITY_ORDER, to_ist_str

_HEADER_BG = colors.HexColor("#1F3864")
_ROW_ALT = colors.HexColor("#F2F2F2")


def _styled_table(data: List[List[str]], widths=None) -> Table:
    t = Table(data, colWidths=widths, repeatRows=1)
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), _HEADER_BG),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("GRID", (0, 0), (-1, -1), 0.25, colors.grey),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, _ROW_ALT]),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return t


def build_pdf(alerts: List[Dict[str, Any]], max_rows: int = 60) -> bytes:
    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    doc = SimpleDocTemplate(buf, pagesize=landscape(A4), title="NIDS Sentinel — Alert Report")

    el: List[Any] = [
        Paragraph("NIDS Sentinel — Alert Report", styles["Title"]),
        Paragraph(
            f"Generated {to_ist_str(datetime.now())} &nbsp;|&nbsp; {len(alerts)} alerts &nbsp;|&nbsp; "
            "Prototype output — not production defence and not proof that an attack occurred.",
            styles["Normal"],
        ),
        Spacer(1, 12),
    ]

    # Severity x review-status breakdown
    breakdown: Dict[tuple, int] = {}
    for a in alerts:
        key = (a.get("severity", "—"), a.get("review_status", "New"))
        breakdown[key] = breakdown.get(key, 0) + 1

    def _sev_rank(s: str) -> int:
        return SEVERITY_ORDER.index(s) if s in SEVERITY_ORDER else 99

    rows = [["Severity", "Review status", "Count"]]
    for (sev, status), count in sorted(breakdown.items(), key=lambda kv: (_sev_rank(kv[0][0]), kv[0][1])):
        rows.append([sev, status, str(count)])
    el += [Paragraph("Severity / review status", styles["Heading2"]),
           _styled_table(rows, [110, 130, 70]), Spacer(1, 14)]

    # Top incidents by confidence
    top = sorted(alerts, key=lambda a: (a.get("confidence") or 0), reverse=True)[:max_rows]
    cols = ["Time (IST)", "Severity", "Source", "Destination", "Port", "Proto", "Attack type", "Conf", "Status"]
    data = [cols]
    for a in top:
        data.append([
            to_ist_str(a.get("timestamp"), suffix=""),
            a.get("severity", "—"),
            a.get("source_ip", "—"),
            a.get("destination_ip", "—"),
            str(a.get("destination_port") if a.get("destination_port") is not None else "—"),
            a.get("protocol", "—"),
            (a.get("attack_type") or "—")[:34],
            f"{a.get('confidence', 0):.2f}",
            a.get("review_status", "New"),
        ])
    el += [Paragraph(f"Top {len(top)} alerts by confidence", styles["Heading2"]),
           _styled_table(data, [95, 48, 92, 92, 36, 40, 150, 34, 60])]

    doc.build(el)
    return buf.getvalue()
