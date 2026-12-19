"""Declarative Sigma-inspired YAML SIEM rule validation and correlation engine."""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta
import json
from pathlib import Path
import re
from typing import Any

import yaml

REQUIRED_TOP_KEYS = (
    "id",
    "title",
    "status",
    "severity",
    "logsource",
    "mitre",
    "detection",
    "falsepositives",
    "remediation",
)
ALLOWED_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}
ALLOWED_STATUSES = {"experimental", "test", "stable"}
ALLOWED_OPERATORS = {"equals", "contains", "endswith", "gt", "in", "regex"}
ALLOWED_AGG_MODES = {"count", "distinct_count"}
SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def _parse_ts(value: str) -> datetime:
    """Parse an ISO-8601 timestamp string into a datetime object."""
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def validate_rule(rule: Any, source_path: str = "<memory>") -> list[str]:
    """Validate a parsed YAML SIEM rule and return a list of schema errors."""
    errors: list[str] = []
    if not isinstance(rule, dict):
        return [f"{source_path}: rule document must be a YAML mapping"]

    for key in REQUIRED_TOP_KEYS:
        if key not in rule or rule[key] in (None, "", []):
            errors.append(f"{source_path}: missing or empty required field '{key}'")

    severity = rule.get("severity")
    if isinstance(severity, str) and severity not in ALLOWED_SEVERITIES:
        errors.append(f"{source_path}: invalid severity '{severity}'")

    status = rule.get("status")
    if isinstance(status, str) and status not in ALLOWED_STATUSES:
        errors.append(f"{source_path}: invalid status '{status}'")

    logsource = rule.get("logsource")
    if isinstance(logsource, dict):
        for subkey in ("category", "service"):
            if not isinstance(logsource.get(subkey), str) or not logsource[subkey].strip():
                errors.append(f"{source_path}: logsource.{subkey} must be a non-empty string")
    elif "logsource" in rule:
        errors.append(f"{source_path}: logsource must be a mapping")

    mitre = rule.get("mitre")
    if isinstance(mitre, dict):
        for subkey in ("tactic", "technique_id"):
            if not isinstance(mitre.get(subkey), str) or not mitre[subkey].strip():
                errors.append(f"{source_path}: mitre.{subkey} must be a non-empty string")
    elif "mitre" in rule:
        errors.append(f"{source_path}: mitre must be a mapping")

    falsepositives = rule.get("falsepositives")
    if "falsepositives" in rule and not isinstance(falsepositives, list):
        errors.append(f"{source_path}: falsepositives must be a list")

    detection = rule.get("detection")
    if isinstance(detection, dict):
        conditions = detection.get("conditions")
        if not isinstance(conditions, list) or not conditions:
            errors.append(f"{source_path}: detection.conditions must be a non-empty list")
        else:
            for idx, cond in enumerate(conditions):
                if not isinstance(cond, dict):
                    errors.append(f"{source_path}: condition[{idx}] must be a mapping")
                    continue
                field = cond.get("field")
                operator = cond.get("operator")
                value = cond.get("value")
                if not isinstance(field, str) or not field.strip():
                    errors.append(f"{source_path}: condition[{idx}].field must be a non-empty string")
                if operator not in ALLOWED_OPERATORS:
                    errors.append(f"{source_path}: condition[{idx}] unsupported operator '{operator}'")
                elif operator == "in" and not isinstance(value, list):
                    errors.append(f"{source_path}: condition[{idx}] 'in' operator requires a list")
                elif operator == "gt" and not isinstance(value, (int, float)):
                    errors.append(f"{source_path}: condition[{idx}] 'gt' operator requires a number")
                elif operator == "regex":
                    if not isinstance(value, str):
                        errors.append(f"{source_path}: condition[{idx}] 'regex' operator requires a string")
                    else:
                        try:
                            re.compile(value)
                        except re.error as exc:
                            errors.append(f"{source_path}: condition[{idx}] invalid regex ({exc})")

        aggregation = detection.get("aggregation")
        if aggregation is not None:
            if not isinstance(aggregation, dict):
                errors.append(f"{source_path}: detection.aggregation must be a mapping")
            else:
                mode = aggregation.get("mode")
                if mode not in ALLOWED_AGG_MODES:
                    errors.append(f"{source_path}: invalid aggregation.mode '{mode}'")
                if not isinstance(aggregation.get("group_by"), str) or not aggregation["group_by"].strip():
                    errors.append(f"{source_path}: aggregation.group_by must be a non-empty string")
                threshold = aggregation.get("threshold")
                if not isinstance(threshold, int) or threshold < 1:
                    errors.append(f"{source_path}: aggregation.threshold must be an integer >= 1")
                window = aggregation.get("timeframe_minutes")
                if not isinstance(window, (int, float)) or window <= 0:
                    errors.append(f"{source_path}: aggregation.timeframe_minutes must be > 0")
                if mode == "distinct_count":
                    df = aggregation.get("distinct_field")
                    if not isinstance(df, str) or not df.strip():
                        errors.append(f"{source_path}: aggregation.distinct_field required for distinct_count")
    elif "detection" in rule:
        errors.append(f"{source_path}: detection must be a mapping")

    return errors


def load_rules(rules_dir: Path) -> list[dict[str, Any]]:
    """Load and validate all YAML detection rules from a directory."""
    if not rules_dir.exists():
        raise FileNotFoundError(f"Rules directory not found: {rules_dir}")

    rule_files = sorted(
        p for p in rules_dir.iterdir() if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}
    )
    if not rule_files:
        raise ValueError(f"No YAML rule files found in {rules_dir}")

    rules: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    all_errors: list[str] = []

    for path in rule_files:
        with path.open("r", encoding="utf-8") as handle:
            parsed = yaml.safe_load(handle)

        errors = validate_rule(parsed, str(path))
        if errors:
            all_errors.extend(errors)
            continue

        rule_id = parsed["id"]
        if rule_id in seen_ids:
            all_errors.append(f"{path}: duplicate rule id '{rule_id}'")
            continue
        seen_ids.add(rule_id)

        # Precompile regex patterns for faster evaluation.
        compiled_conditions = []
        for cond in parsed["detection"]["conditions"]:
            entry = dict(cond)
            if entry["operator"] == "regex":
                entry["_compiled"] = re.compile(entry["value"])
            compiled_conditions.append(entry)

        normalized = dict(parsed)
        normalized["detection"] = dict(parsed["detection"])
        normalized["detection"]["conditions"] = compiled_conditions
        normalized["_source_file"] = path.name
        rules.append(normalized)

    if all_errors:
        raise ValueError("Rule validation failed:\n" + "\n".join(all_errors))

    return rules


def load_events(events_file: Path) -> list[dict[str, Any]]:
    """Read newline-delimited JSON telemetry events."""
    events: list[dict[str, Any]] = []
    with events_file.open("r", encoding="utf-8") as handle:
        for line in handle:
            stripped = line.strip()
            if stripped:
                events.append(json.loads(stripped))
    return events


def _match_condition(event: dict[str, Any], cond: dict[str, Any]) -> bool:
    """Evaluate a single declarative detection condition against an event."""
    field = cond["field"]
    if field not in event:
        return False

    actual = event[field]
    expected = cond["value"]
    operator = cond["operator"]

    if operator == "equals":
        return actual == expected
    if operator == "contains":
        return isinstance(actual, str) and isinstance(expected, str) and expected in actual
    if operator == "endswith":
        return isinstance(actual, str) and isinstance(expected, str) and actual.endswith(expected)
    if operator == "gt":
        return isinstance(actual, (int, float)) and not isinstance(actual, bool) and actual > expected
    if operator == "in":
        return actual in expected
    if operator == "regex":
        if not isinstance(actual, str):
            return False
        pattern = cond.get("_compiled") or re.compile(expected)
        return pattern.search(actual) is not None
    return False


def _matches_rule_conditions(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    """Return True if an event matches the rule logsource and all conditions."""
    if event.get("logsource") != rule["logsource"]["category"]:
        return False
    return all(_match_condition(event, cond) for cond in rule["detection"]["conditions"])


def _compact_sample(event: dict[str, Any]) -> dict[str, Any]:
    """Extract a concise non-sensitive summary of a matched event."""
    summary: dict[str, Any] = {
        "event_id": event.get("event_id"),
        "timestamp": event.get("timestamp"),
        "source_ip": event.get("source_ip"),
    }
    for field in ("username", "event_name", "event_type", "policy_arn", "query_domain"):
        if field in event and event[field] is not None:
            summary[field] = event[field]
    return summary


def evaluate_events(
    rules: list[dict[str, Any]],
    events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Run stateless and sliding-window stateful rules across sorted telemetry."""
    indexed_events = sorted(
        ((_parse_ts(ev["timestamp"]), ev) for ev in events),
        key=lambda item: item[0],
    )

    alerts: list[dict[str, Any]] = []
    alert_seq = 1

    # Stateful tracking structures keyed by (rule_id, group_key).
    windows: dict[tuple[str, str], deque[tuple[datetime, dict[str, Any]]]] = defaultdict(deque)
    active_alerts: dict[tuple[str, str], tuple[datetime, dict[str, Any]]] = {}

    stateless_rules = [r for r in rules if "aggregation" not in r["detection"]]
    stateful_rules = [r for r in rules if "aggregation" in r["detection"]]

    for ts, event in indexed_events:
        # 1. Stateless single-event rules.
        for rule in stateless_rules:
            if not _matches_rule_conditions(event, rule):
                continue
            entity = (
                event.get("username")
                or event.get("source_ip")
                or event.get("query_domain")
                or "unknown"
            )
            alerts.append(
                {
                    "alert_id": f"ALRT-{alert_seq:04d}",
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "logsource": rule["logsource"]["category"],
                    "mitre": dict(rule["mitre"]),
                    "alert_type": "stateless",
                    "timestamp": event["timestamp"],
                    "entity": str(entity),
                    "event_count": 1,
                    "matched_event_ids": [event["event_id"]],
                    "sample_events": [_compact_sample(event)],
                    "remediation": rule["remediation"],
                }
            )
            alert_seq += 1

        # 2. Stateful sliding-window correlation rules.
        for rule in stateful_rules:
            if not _matches_rule_conditions(event, rule):
                continue

            agg = rule["detection"]["aggregation"]
            group_val = event.get(agg["group_by"])
            if group_val is None:
                continue

            key = (rule["id"], str(group_val))
            window_span = timedelta(minutes=agg["timeframe_minutes"])

            # Absorb trailing burst events into an active correlated alert.
            if key in active_alerts:
                expires_at, existing = active_alerts[key]
                if ts <= expires_at:
                    existing["matched_event_ids"].append(event["event_id"])
                    existing["event_count"] = len(existing["matched_event_ids"])
                    existing["window_end"] = event["timestamp"]
                    if agg["mode"] == "distinct_count":
                        dval = event.get(agg["distinct_field"])
                        if dval is not None:
                            existing.setdefault("_distinct_set", set()).add(str(dval))
                            existing["distinct_count"] = len(existing["_distinct_set"])
                    if len(existing["sample_events"]) < 3:
                        existing["sample_events"].append(_compact_sample(event))
                    continue
                del active_alerts[key]

            bucket = windows[key]
            bucket.append((ts, event))
            cutoff = ts - window_span
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()

            if agg["mode"] == "distinct_count":
                distinct_vals = {
                    str(item[1].get(agg["distinct_field"]))
                    for item in bucket
                    if item[1].get(agg["distinct_field"]) is not None
                }
                metric = len(distinct_vals)
            else:
                distinct_vals = set()
                metric = len(bucket)

            if metric >= agg["threshold"]:
                matched = [item[1] for item in bucket]
                alert: dict[str, Any] = {
                    "alert_id": f"ALRT-{alert_seq:04d}",
                    "rule_id": rule["id"],
                    "title": rule["title"],
                    "severity": rule["severity"],
                    "logsource": rule["logsource"]["category"],
                    "mitre": dict(rule["mitre"]),
                    "alert_type": "stateful",
                    "timestamp": matched[-1]["timestamp"],
                    "window_start": matched[0]["timestamp"],
                    "window_end": matched[-1]["timestamp"],
                    "entity": str(group_val),
                    "event_count": len(matched),
                    "matched_event_ids": [m["event_id"] for m in matched],
                    "sample_events": [_compact_sample(m) for m in matched[:3]],
                    "remediation": rule["remediation"],
                }
                if agg["mode"] == "distinct_count":
                    alert["distinct_count"] = metric
                    alert["_distinct_set"] = set(distinct_vals)

                alerts.append(alert)
                alert_seq += 1
                active_alerts[key] = (ts + window_span, alert)
                bucket.clear()

    # Strip internal tracking sets before returning alerts.
    for alert in alerts:
        alert.pop("_distinct_set", None)

    return alerts


def compute_metrics(
    rules: list[dict[str, Any]],
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Compute detection effectiveness metrics and MITRE coverage summary."""
    flagged_event_ids: set[str] = set()
    for alert in alerts:
        flagged_event_ids.update(alert["matched_event_ids"])

    tp = fp = fn = tn = 0
    for ev in events:
        is_attack = bool(ev.get("is_attack", False))
        flagged = ev["event_id"] in flagged_event_ids
        if is_attack and flagged:
            tp += 1
        elif not is_attack and flagged:
            fp += 1
        elif is_attack and not flagged:
            fn += 1
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 1.0
    recall = tp / (tp + fn) if (tp + fn) else 1.0
    f1_score = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    alerts_by_rule = Counter(a["rule_id"] for a in alerts)
    alerts_by_severity = Counter(a["severity"] for a in alerts)
    alerts_by_tactic = Counter(a["mitre"]["tactic"] for a in alerts)
    events_by_logsource = Counter(e["logsource"] for e in events)

    rule_summaries = []
    for rule in sorted(rules, key=lambda r: (SEVERITY_ORDER.get(r["severity"], 9), r["id"])):
        rule_summaries.append(
            {
                "rule_id": rule["id"],
                "title": rule["title"],
                "severity": rule["severity"],
                "logsource": rule["logsource"]["category"],
                "tactic": rule["mitre"]["tactic"],
                "technique_id": rule["mitre"]["technique_id"],
                "type": "stateful" if "aggregation" in rule["detection"] else "stateless",
                "alert_count": alerts_by_rule.get(rule["id"], 0),
            }
        )

    tactic_coverage: dict[str, dict[str, Any]] = {}
    for rule in rules:
        tactic = rule["mitre"]["tactic"]
        entry = tactic_coverage.setdefault(
            tactic,
            {"rules_count": 0, "alerts_count": 0, "techniques": []},
        )
        entry["rules_count"] += 1
        entry["alerts_count"] += alerts_by_rule.get(rule["id"], 0)
        tech = rule["mitre"]["technique_id"]
        if tech not in entry["techniques"]:
            entry["techniques"].append(tech)

    return {
        "total_events": len(events),
        "total_rules": len(rules),
        "total_alerts": len(alerts),
        "events_by_logsource": dict(events_by_logsource),
        "alerts_by_severity": {
            sev: alerts_by_severity.get(sev, 0) for sev in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        },
        "evaluation": {
            "true_positive_events": tp,
            "false_positive_events": fp,
            "false_negative_events": fn,
            "true_negative_events": tn,
            "precision": round(precision, 4),
            "recall": round(recall, 4),
            "f1_score": round(f1_score, 4),
            "false_positive_rate": round(fpr, 6),
        },
        "mitre_tactics": tactic_coverage,
        "rules": rule_summaries,
    }
