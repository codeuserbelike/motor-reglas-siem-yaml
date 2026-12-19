"""Pytest suite for YAML rule validation, detection accuracy, and HTML XSS safety."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

from src.generate_events import generate_synthetic_events, shannon_entropy
from src.html_report import render_html_report
from src.rule_engine import compute_metrics, evaluate_events, load_rules, validate_rule

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
BASE_TS = datetime(2026, 3, 15, 12, 0, 0, tzinfo=timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def test_all_production_yaml_rules_valid() -> None:
    """All 6 YAML rules in rules/ pass schema validation and invalid schemas fail."""
    rules = load_rules(RULES_DIR)
    assert len(rules) == 6
    rule_ids = {r["id"] for r in rules}
    assert rule_ids == {
        "SIEM-CT-001",
        "SIEM-CT-002",
        "SIEM-AUTH-001",
        "SIEM-AUTH-002",
        "SIEM-DNS-001",
        "SIEM-AUTH-003",
    }

    bad_rule = {"id": "BROKEN-1", "severity": "INVALID", "detection": {"conditions": []}}
    errors = validate_rule(bad_rule, "broken.yml")
    assert len(errors) >= 3


def test_stateless_cloudtrail_stop_logging_and_iam_admin() -> None:
    """Stateless CloudTrail rules flag logging tampering and IAM admin grants only."""
    rules = load_rules(RULES_DIR)
    events = [
        {
            "event_id": "E-1",
            "timestamp": _iso(BASE_TS),
            "logsource": "cloudtrail",
            "event_name": "StopLogging",
            "username": "ops.nube",
            "source_ip": "203.0.113.10",
        },
        {
            "event_id": "E-2",
            "timestamp": _iso(BASE_TS + timedelta(minutes=1)),
            "logsource": "cloudtrail",
            "event_name": "AttachUserPolicy",
            "username": "ops.nube",
            "source_ip": "203.0.113.10",
            "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
        },
        {
            "event_id": "E-3",
            "timestamp": _iso(BASE_TS + timedelta(minutes=2)),
            "logsource": "cloudtrail",
            "event_name": "AttachUserPolicy",
            "username": "ops.nube",
            "source_ip": "192.0.2.20",
            "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
        },
    ]

    alerts = evaluate_events(rules, events)
    assert [a["rule_id"] for a in alerts] == ["SIEM-CT-001", "SIEM-CT-002"]


def test_stateful_password_spray_vs_single_user_typo() -> None:
    """Password spray triggers on >=5 distinct users; single-user typos trigger 0 alerts."""
    rules = load_rules(RULES_DIR)

    # 8 failed logins for the SAME user -> must NOT fire password spray.
    typo_events = [
        {
            "event_id": f"TYPO-{i}",
            "timestamp": _iso(BASE_TS + timedelta(seconds=i * 15)),
            "logsource": "auth",
            "event_type": "login_failure",
            "username": "diego.torres",
            "source_ip": "192.0.2.44",
        }
        for i in range(8)
    ]
    assert evaluate_events(rules, typo_events) == []

    # 6 failed logins across 6 DISTINCT users from one IP within 5 minutes -> must fire 1 alert.
    spray_events = [
        {
            "event_id": f"SPRAY-{i}",
            "timestamp": _iso(BASE_TS + timedelta(seconds=i * 30)),
            "logsource": "auth",
            "event_type": "login_failure",
            "username": f"user{i}.banco",
            "source_ip": "203.0.113.80",
        }
        for i in range(6)
    ]
    alerts = evaluate_events(rules, spray_events)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SIEM-AUTH-002"
    assert alerts[0]["distinct_count"] == 6
    assert alerts[0]["event_count"] == 6


def test_stateful_mfa_fatigue_window() -> None:
    """MFA fatigue triggers on >=6 denials within 5 min and ignores sparse denials."""
    rules = load_rules(RULES_DIR)

    # 6 denials spread 3 minutes apart (15 min total) -> outside 5-min sliding window.
    sparse = [
        {
            "event_id": f"MFA-S-{i}",
            "timestamp": _iso(BASE_TS + timedelta(minutes=i * 3)),
            "logsource": "auth",
            "event_type": "mfa_push_denied",
            "username": "sofia.mendez",
            "source_ip": "192.0.2.31",
        }
        for i in range(6)
    ]
    assert evaluate_events(rules, sparse) == []

    # 7 denials in 3 minutes -> triggers exactly 1 correlated MFA fatigue alert.
    burst = [
        {
            "event_id": f"MFA-B-{i}",
            "timestamp": _iso(BASE_TS + timedelta(seconds=i * 25)),
            "logsource": "auth",
            "event_type": "mfa_push_denied",
            "username": "ana.gomez",
            "source_ip": "203.0.113.71",
        }
        for i in range(7)
    ]
    alerts = evaluate_events(rules, burst)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SIEM-AUTH-003"
    assert alerts[0]["event_count"] == 7


def test_dns_tunneling_entropy_detection() -> None:
    """DNS rule flags long high-entropy alphanumeric labels and skips benign domains."""
    rules = load_rules(RULES_DIR)
    suspicious_label = "a9k2m7p4x8q1z5w3b6n0c9v2d4f8g1h7j3r6t5"
    suspicious_domain = f"{suspicious_label}.sync-edge.example"
    benign_long = "estados-cuenta-clientes-corporativos-archivo-mensual.banco-core.example"
    benign_short = "a8f3k9m2p5x7q1.cdn-assets.example"

    events = [
        {
            "event_id": "DNS-1",
            "timestamp": _iso(BASE_TS),
            "logsource": "dns",
            "query_domain": suspicious_domain,
            "query_length": len(suspicious_domain),
            "subdomain_entropy": shannon_entropy(suspicious_label),
            "source_ip": "192.0.2.70",
        },
        {
            "event_id": "DNS-2",
            "timestamp": _iso(BASE_TS + timedelta(seconds=10)),
            "logsource": "dns",
            "query_domain": benign_long,
            "query_length": len(benign_long),
            "subdomain_entropy": shannon_entropy(benign_long.split(".")[0]),
            "source_ip": "192.0.2.50",
        },
        {
            "event_id": "DNS-3",
            "timestamp": _iso(BASE_TS + timedelta(seconds=20)),
            "logsource": "dns",
            "query_domain": benign_short,
            "query_length": len(benign_short),
            "subdomain_entropy": shannon_entropy(benign_short.split(".")[0]),
            "source_ip": "192.0.2.50",
        },
    ]

    alerts = evaluate_events(rules, events)
    assert len(alerts) == 1
    assert alerts[0]["rule_id"] == "SIEM-DNS-001"
    assert alerts[0]["matched_event_ids"] == ["DNS-1"]


def test_zero_false_positives_on_clean_baseline() -> None:
    """Clean baseline (including benign edge cases) yields 0 alerts and full dataset achieves 100% recall."""
    rules = load_rules(RULES_DIR)
    all_events = generate_synthetic_events()
    benign_only = [ev for ev in all_events if not ev["is_attack"]]

    assert evaluate_events(rules, benign_only) == []

    all_alerts = evaluate_events(rules, all_events)
    summary = compute_metrics(rules, all_events, all_alerts)
    assert summary["evaluation"]["false_positive_events"] == 0
    assert summary["evaluation"]["precision"] == 1.0
    assert summary["evaluation"]["recall"] == 1.0


def test_html_report_xss_escaping() -> None:
    """HTML report strictly escapes untrusted characters in alert metadata."""
    xss_payload = '<script>alert("xss")</script>'
    summary = {
        "total_events": 1,
        "total_rules": 1,
        "total_alerts": 1,
        "evaluation": {"precision": 1.0, "recall": 1.0, "false_positive_rate": 0.0},
        "mitre_tactics": {
            "Defense Evasion": {"rules_count": 1, "alerts_count": 1, "techniques": ["T1562"]}
        },
        "rules": [
            {
                "rule_id": "SIEM-XSS-1",
                "title": xss_payload,
                "severity": "HIGH",
                "logsource": "auth",
                "tactic": "Defense Evasion",
                "technique_id": "T1562",
                "type": "stateless",
                "alert_count": 1,
            }
        ],
    }
    alerts = [
        {
            "alert_id": "ALRT-0001",
            "timestamp": "2026-03-15T12:00:00Z",
            "severity": "HIGH",
            "rule_id": "SIEM-XSS-1",
            "title": xss_payload,
            "entity": f'user" onmouseover="x {xss_payload}',
            "mitre": {"tactic": "Defense Evasion", "technique_id": "T1562"},
            "event_count": 1,
            "remediation": f"Revoke {xss_payload}",
        }
    ]

    html_doc = render_html_report(summary, alerts)
    assert "<script>" not in html_doc
    assert "&lt;script&gt;alert(&quot;xss&quot;)&lt;/script&gt;" in html_doc
