"""
Model evaluation — benchmark the rule engine against labelled ground truth.

Reuses the *actual* detection engine (not a re-implementation) with
deduplication disabled, so a record counts as a positive prediction whenever
any rule fires on it. Metrics are computed honestly on labelled data only;
unlabelled datasets are rejected rather than reporting a fabricated score.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import replace
from typing import Any, Dict, List, Optional

from nids.config import DetectionConfig, to_ist_str
from nids.rule_engine import DetectorState, RuleBasedDetector

NORMAL_LABELS = {
    "normal", "benign", "0", "false", "clean", "ok",
    "legitimate", "safe", "regular",
}


class EvaluationError(Exception):
    pass


def evaluate(records: List[Dict[str, Any]], base_config: Optional[DetectionConfig] = None) -> Dict[str, Any]:
    """
    records: parsed rows from validate.validate_csv (must include a 'label').
    Returns metrics, confusion matrix, per-class rates and sample rows.
    """
    labelled = [r for r in records if r.get("label")]
    if not labelled:
        raise EvaluationError(
            "No ground-truth labels found. Evaluation needs a 'label' column with "
            "normal/attack values — accuracy cannot be computed on unlabelled data."
        )

    normals = [r for r in labelled if r["label"].lower() in NORMAL_LABELS]
    attacks = [r for r in labelled if r["label"].lower() not in NORMAL_LABELS]
    if not normals or not attacks:
        raise EvaluationError(
            "Dataset must contain BOTH normal and attack traffic for a valid evaluation. "
            f"Found {len(normals)} normal and {len(attacks)} attack records."
        )

    cfg = replace(base_config or DetectionConfig(), enable_deduplication=False)
    detector = RuleBasedDetector(cfg)
    state = DetectorState()

    tp = tn = fp = fn = 0
    class_stats: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "correct": 0})
    samples: List[Dict[str, Any]] = []

    for i, row in enumerate(labelled):
        label = row["label"]
        actual_attack = label.lower() not in NORMAL_LABELS
        alert = detector.evaluate_record(row, state)
        predicted_attack = alert is not None

        if actual_attack and predicted_attack:
            outcome = "TP"; tp += 1
        elif not actual_attack and not predicted_attack:
            outcome = "TN"; tn += 1
        elif not actual_attack and predicted_attack:
            outcome = "FP"; fp += 1
        else:
            outcome = "FN"; fn += 1

        correct = (actual_attack == predicted_attack)
        class_stats[label]["total"] += 1
        if correct:
            class_stats[label]["correct"] += 1

        if len(samples) < 50:
            samples.append({
                "row": i + 1,
                "timestamp": to_ist_str(row["timestamp"], suffix=""),
                "source_ip": row["source_ip"],
                "destination_ip": row["destination_ip"],
                "destination_port": row["destination_port"],
                "protocol": row["protocol"],
                "actual": label,
                "predicted": "Attack" if predicted_attack else "Normal",
                "outcome": outcome,
                "correct": correct,
                "reason": alert["description"] if alert else "Benign traffic, no rules triggered",
            })

    total = len(labelled)
    accuracy = (tp + tn) / total if total else 0.0
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall) / (precision + recall) if (precision + recall) else 0.0

    per_class = []
    for label, s in sorted(class_stats.items(), key=lambda kv: kv[0].lower()):
        rate = s["correct"] / s["total"] if s["total"] else 0.0
        per_class.append({
            "label": label,
            "total": s["total"],
            "correct": s["correct"],
            "rate": round(rate * 100, 1),
        })

    return {
        "total": total,
        "normal_count": len(normals),
        "attack_count": len(attacks),
        "accuracy": round(accuracy * 100, 2),
        "precision": round(precision * 100, 2),
        "recall": round(recall * 100, 2),
        "f1": round(f1 * 100, 2),
        "confusion": {"tp": tp, "tn": tn, "fp": fp, "fn": fn},
        "per_class": per_class,
        "samples": samples,
    }
