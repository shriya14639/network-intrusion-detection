"""
Batch detection orchestration.

Ties the rule engine to persistence and the audit trail: given parsed records
it creates a detection run, evaluates every record, stores the resulting
alerts, closes the run and logs the action.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from nids import db
from nids.config import RULE_VERSION, DetectionConfig
from nids.rule_engine import RuleBasedDetector


def run_detection(
    records: List[Dict[str, Any]],
    dataset_id: Optional[int],
    user_id: Optional[int],
    config: Optional[DetectionConfig] = None,
) -> Dict[str, Any]:
    """Run the engine over `records`, persist alerts, and return a summary."""
    detector = RuleBasedDetector(config)
    run_id = db.add_run(dataset_id, RULE_VERSION, mode="batch")
    alerts = detector.run(records)
    db.insert_alerts(run_id, alerts)
    db.finish_run(run_id, total_samples=len(records), total_alerts=len(alerts))
    if user_id is not None:
        db.log_action(user_id, f"detection run {run_id}", details=f"{len(alerts)} alerts / {len(records)} records")
    return {"run_id": run_id, "total_records": len(records), "total_alerts": len(alerts), "alerts": alerts}
