"""
Live streaming detection.

This is what makes the engine's incremental design pay off. A `LiveStream`
holds one long-lived `DetectorState` and replays a dataset record-by-record;
each `step()` advances the cursor by a few records, feeds them through the
*same* stateful detector the batch path uses, persists any alerts under a
dedicated live run, and returns what just fired. The Streamlit monitor calls
`step()` on a timer so alerts surface in real time with the sliding-window
rules building up exactly as they would on a live feed.

Framework-agnostic on purpose: the app keeps one LiveStream in session state
and drives it from an auto-refreshing fragment.
"""

from __future__ import annotations

from collections import deque
from typing import Any, Dict, List, Optional

from nids import db
from nids.config import RULE_VERSION, DetectionConfig, SEVERITY_ORDER
from nids.rule_engine import DetectorState, RuleBasedDetector


class LiveStream:
    def __init__(
        self,
        records: List[Dict[str, Any]],
        dataset_id: Optional[int],
        user_id: Optional[int],
        config: Optional[DetectionConfig] = None,
        feed_size: int = 60,
    ):
        self.records = records
        self.detector = RuleBasedDetector(config)
        self.state = DetectorState()
        self.cursor = 0
        self.alert_count = 0
        self.user_id = user_id
        self.feed: deque = deque(maxlen=feed_size)   # most recent alerts (dicts + id)
        self.severity_counts = {s: 0 for s in SEVERITY_ORDER}
        self.attack_counts: Dict[str, int] = {}
        self.timeline: List[Dict[str, Any]] = []     # per-step: processed vs alerts
        self.run_id = db.add_run(dataset_id, RULE_VERSION + "+live", mode="live")
        if user_id is not None:
            db.log_action(user_id, f"live monitor started (run {self.run_id})",
                          details=f"{len(records)} records queued")

    @property
    def total(self) -> int:
        return len(self.records)

    @property
    def done(self) -> bool:
        return self.cursor >= self.total

    @property
    def progress(self) -> float:
        return self.cursor / self.total if self.total else 1.0

    def step(self, batch_size: int = 20) -> List[Dict[str, Any]]:
        """Process up to `batch_size` records; return alerts raised this step."""
        new_alerts: List[Dict[str, Any]] = []
        end = min(self.cursor + batch_size, self.total)
        for i in range(self.cursor, end):
            alert = self.detector.evaluate_record(self.records[i], self.state)
            if alert is not None:
                alert_id = db.insert_alert(self.run_id, alert)
                enriched = {"alert_id": alert_id, **alert}
                new_alerts.append(enriched)
                self.feed.appendleft(enriched)
                self.alert_count += 1
                sev = alert.get("severity", "Low")
                if sev in self.severity_counts:
                    self.severity_counts[sev] += 1
                at = alert.get("attack_type", "Unknown")
                self.attack_counts[at] = self.attack_counts.get(at, 0) + 1
        self.cursor = end

        self.timeline.append({"processed": self.cursor, "alerts": self.alert_count})
        db.bump_run(self.run_id, total_samples=self.cursor, total_alerts=self.alert_count)

        if self.done:
            db.finish_run(self.run_id, total_samples=self.cursor,
                          total_alerts=self.alert_count, status="completed")
            if self.user_id is not None:
                db.log_action(self.user_id, f"live monitor completed (run {self.run_id})",
                              details=f"{self.alert_count} alerts / {self.total} records")
        return new_alerts

    def finalize(self) -> None:
        """Mark the run stopped early (user pressed stop before the stream ended)."""
        if not self.done:
            db.finish_run(self.run_id, total_samples=self.cursor,
                          total_alerts=self.alert_count, status="stopped")
            if self.user_id is not None:
                db.log_action(self.user_id, f"live monitor stopped (run {self.run_id})",
                              details=f"{self.alert_count} alerts / {self.cursor} of {self.total} records")
