"""Detect -> Isolate -> Recover: Streaming Data Expectation & Quarantine Gate
for Autonomous Robotics Edge Pipelines and AI Data Center GPU Clusters.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any


@dataclass
class TelemetryRule:
    metric: str
    min_val: float
    max_val: float
    severity: str = "CRITICAL"
    action: str = "QUARANTINE"


DEFAULT_EDGE_RULES: list[TelemetryRule] = [
    TelemetryRule("gpu_temp_c", 10.0, 88.0, severity="CRITICAL", action="THROTTLE_AND_QUARANTINE"),
    TelemetryRule("coolant_flow_lpm", 1.2, 60.0, severity="HIGH", action="ISOLATE_RACK"),
    TelemetryRule("robot_velocity_mps", -3.5, 3.5, severity="CRITICAL", action="EMERGENCY_BRAKE_QUARANTINE"),
    TelemetryRule("motor_torque_nm", -120.0, 120.0, severity="HIGH", action="CLAMP_AND_QUARANTINE"),
    TelemetryRule("egress_mbps", 0.0, 2500.0, severity="HIGH", action="BLOCK_EGRESS"),
]


@dataclass
class GateResult:
    accepted: list[dict[str, Any]] = field(default_factory=list)
    quarantined: list[dict[str, Any]] = field(default_factory=list)
    circuit_breaker_tripped: bool = False

    def summary(self) -> dict[str, Any]:
        total = len(self.accepted) + len(self.quarantined)
        return {
            "total": total,
            "accepted": len(self.accepted),
            "quarantined": len(self.quarantined),
            "quarantine_rate_pct": round((len(self.quarantined) / max(1, total)) * 100.0, 2),
            "circuit_breaker_tripped": self.circuit_breaker_tripped,
        }


def evaluate_telemetry_batch(
    records: list[dict[str, Any]],
    *,
    rules: list[TelemetryRule] | None = None,
    max_quarantine_ratio: float = 0.25,
) -> GateResult:
    """Validate batch against safety expectations; bad records go cleanly to quarantine instead of crashing state."""
    active_rules = {r.metric: r for r in (rules or DEFAULT_EDGE_RULES)}
    out = GateResult()
    for idx, rec in enumerate(records):
        violations: list[dict[str, Any]] = []
        if not isinstance(rec, dict):
            out.quarantined.append({"index": idx, "raw": rec, "violations": ["malformed_record"]})
            continue
        for key, rule in active_rules.items():
            if key not in rec:
                continue
            try:
                val = float(rec[key])
            except (TypeError, ValueError):
                violations.append({"metric": key, "value": rec[key], "rule": "non_numeric", "action": rule.action})
                continue
            if val != val or val < rule.min_val or val > rule.max_val:
                violations.append({
                    "metric": key,
                    "value": val,
                    "allowed": [rule.min_val, rule.max_val],
                    "severity": rule.severity,
                    "action": rule.action,
                })
        if violations:
            out.quarantined.append({"index": idx, "record": rec, "violations": violations})
        else:
            out.accepted.append(rec)

    total = len(records)
    if total >= 4 and (len(out.quarantined) / total) > max_quarantine_ratio:
        out.circuit_breaker_tripped = True
    return out
