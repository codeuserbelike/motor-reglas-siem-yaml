"""Synthetic offline banking telemetry generator (RFC 5737 IPs & .example domains)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
import json
import math
from pathlib import Path
import random
from typing import Any

SEED = 42
TARGET_EVENTS = 8000
BASE_TIME = datetime(2026, 3, 15, 0, 0, 0, tzinfo=timezone.utc)

NORMAL_USERS = [
    "ana.gomez",
    "carlos.ruiz",
    "elena.vega",
    "diego.torres",
    "sofia.mendez",
    "luis.castro",
    "paula.reyes",
    "jorge.silva",
    "camila.ortiz",
    "mateo.vargas",
    "valeria.rios",
    "andres.molina",
    "laura.pardo",
    "david.romero",
    "natalia.cruz",
    "svc.auditoria",
    "ops.nube",
    "sec.soc",
]

BENIGN_CT_EVENTS = [
    "DescribeTrails",
    "GetTrailStatus",
    "LookupEvents",
    "ListBuckets",
    "GetObject",
    "ListUsers",
    "AssumeRole",
    "GetPolicy",
]

BENIGN_DOMAINS = [
    "portal.banco-core.example",
    "api-pagos.banco-core.example",
    "sso.identidad.example",
    "cdn-static.banco-core.example",
    "correo.corporativo.example",
    "metricas.observabilidad.example",
    "reportes.tesoreria.example",
    "banca-movil.banco-core.example",
]

ALPHANUM = "abcdefghijklmnopqrstuvwxyz0123456789"


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def _iso(dt: datetime) -> str:
    return dt.isoformat().replace("+00:00", "Z")


def _high_entropy_label(rng: random.Random, length: int = 38) -> str:
    """Generate a synthetic high-entropy alphanumeric subdomain label."""
    chars = list(ALPHANUM)
    rng.shuffle(chars)
    base = chars[: min(length, len(chars))]
    while len(base) < length:
        base.append(rng.choice(ALPHANUM))
    rng.shuffle(base)
    return "".join(base)


def generate_synthetic_events(
    total_events: int = TARGET_EVENTS,
    seed: int = SEED,
) -> list[dict[str, Any]]:
    """Build deterministic synthetic telemetry with benign edge cases and attack scenarios."""
    rng = random.Random(seed)
    raw_events: list[tuple[datetime, dict[str, Any]]] = []

    def add_event(ts: datetime, payload: dict[str, Any]) -> None:
        record = dict(payload)
        record["timestamp"] = _iso(ts)
        raw_events.append((ts, record))

    # ------------------------------------------------------------------
    # 1. Injected multi-stage synthetic attack scenarios (ground truth)
    # ------------------------------------------------------------------
    # SIEM-CT-001: CloudTrail StopLogging / DeleteTrail (3 events)
    for offset_min, action, ip in [
        (192, "StopLogging", "203.0.113.11"),
        (705, "DeleteTrail", "203.0.113.12"),
        (1162, "StopLogging", "198.51.100.21"),
    ]:
        add_event(
            BASE_TIME + timedelta(minutes=offset_min),
            {
                "logsource": "cloudtrail",
                "event_name": action,
                "username": "ops.nube",
                "source_ip": ip,
                "trail_name": "prod-audit-trail",
                "is_attack": True,
                "attack_scenario": "SIEM-CT-001",
            },
        )

    # SIEM-CT-002: IAM AdministratorAccess grant (4 events)
    for offset_min, action, user, ip in [
        (198, "AttachUserPolicy", "svc.auditoria", "203.0.113.11"),
        (570, "PutUserPolicy", "andres.molina", "203.0.113.19"),
        (850, "AttachUserPolicy", "mateo.vargas", "198.51.100.34"),
        (1170, "AttachUserPolicy", "ops.nube", "198.51.100.21"),
    ]:
        add_event(
            BASE_TIME + timedelta(minutes=offset_min),
            {
                "logsource": "cloudtrail",
                "event_name": action,
                "username": user,
                "source_ip": ip,
                "policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                "is_attack": True,
                "attack_scenario": "SIEM-CT-002",
            },
        )

    # SIEM-AUTH-001: Impossible travel from high-risk ASN (6 events)
    for offset_min, user, ip, velocity in [
        (160, "camila.ortiz", "203.0.113.60", 1420),
        (375, "david.romero", "203.0.113.61", 2850),
        (650, "laura.pardo", "198.51.100.62", 1890),
        (845, "valeria.rios", "203.0.113.63", 3610),
        (1092, "natalia.cruz", "198.51.100.64", 1290),
        (1300, "carlos.ruiz", "203.0.113.65", 4120),
    ]:
        add_event(
            BASE_TIME + timedelta(minutes=offset_min),
            {
                "logsource": "auth",
                "event_type": "login_success",
                "username": user,
                "source_ip": ip,
                "geo_velocity_kmh": velocity,
                "asn_risk": "high",
                "is_attack": True,
                "attack_scenario": "SIEM-AUTH-001",
            },
        )

    # SIEM-AUTH-002: Password spraying bursts (4 bursts x 7 distinct users = 28 events)
    spray_bursts = [
        (120, "203.0.113.41", NORMAL_USERS[0:7]),
        (480, "203.0.113.52", NORMAL_USERS[4:11]),
        (930, "198.51.100.88", NORMAL_USERS[7:14]),
        (1240, "203.0.113.95", NORMAL_USERS[2:9]),
    ]
    for start_min, src_ip, targets in spray_bursts:
        for idx, user in enumerate(targets):
            add_event(
                BASE_TIME + timedelta(minutes=start_min, seconds=idx * 40),
                {
                    "logsource": "auth",
                    "event_type": "login_failure",
                    "username": user,
                    "source_ip": src_ip,
                    "geo_velocity_kmh": 0,
                    "asn_risk": "medium",
                    "is_attack": True,
                    "attack_scenario": "SIEM-AUTH-002",
                },
            )

    # SIEM-DNS-001: High-length, high-entropy DNS tunneling queries (12 events)
    dns_offsets = [260, 261, 262, 263, 795, 796, 797, 798, 1205, 1206, 1207, 1208]
    for idx, offset_min in enumerate(dns_offsets):
        label = _high_entropy_label(rng, length=38 + (idx % 5))
        domain = f"{label}.sync-edge.example"
        add_event(
            BASE_TIME + timedelta(minutes=offset_min, seconds=(idx * 17) % 55),
            {
                "logsource": "dns",
                "query_domain": domain,
                "query_length": len(domain),
                "subdomain_entropy": shannon_entropy(label),
                "source_ip": f"192.0.2.{70 + (idx % 3)}",
                "is_attack": True,
                "attack_scenario": "SIEM-DNS-001",
            },
        )

    # SIEM-AUTH-003: Push notification fatigue bursts (4 bursts x 7-8 denials = 30 events)
    push_fatigue_bursts = [
        (210, "ana.gomez", "203.0.113.71", 7),
        (620, "luis.castro", "203.0.113.72", 8),
        (985, "paula.reyes", "198.51.100.73", 7),
        (1340, "jorge.silva", "203.0.113.74", 8),
    ]
    for start_min, user, src_ip, count in push_fatigue_bursts:
        for idx in range(count):
            add_event(
                BASE_TIME + timedelta(minutes=start_min, seconds=idx * 25),
                {
                    "logsource": "auth",
                    "event_type": "mfa_push_denied",
                    "username": user,
                    "source_ip": src_ip,
                    "is_attack": True,
                    "attack_scenario": "SIEM-AUTH-003",
                },
            )

    # ------------------------------------------------------------------
    # 2. Tricky benign edge cases (must produce ZERO false positives)
    # ------------------------------------------------------------------
    # Benign IAM policy attachment (ReadOnlyAccess, not AdministratorAccess)
    for offset_min in (140, 510, 1020):
        add_event(
            BASE_TIME + timedelta(minutes=offset_min),
            {
                "logsource": "cloudtrail",
                "event_name": "AttachUserPolicy",
                "username": "ops.nube",
                "source_ip": "192.0.2.20",
                "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    # Benign single-user repeated typos (8 failures, same user -> distinct_count == 1)
    for idx in range(8):
        add_event(
            BASE_TIME + timedelta(minutes=300, seconds=idx * 20),
            {
                "logsource": "auth",
                "event_type": "login_failure",
                "username": "diego.torres",
                "source_ip": "192.0.2.44",
                "geo_velocity_kmh": 0,
                "asn_risk": "low",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    # Benign corporate NAT failures below threshold (4 distinct users < 5)
    for idx, user in enumerate(["diego.torres", "sofia.mendez", "laura.pardo", "david.romero"]):
        add_event(
            BASE_TIME + timedelta(minutes=430, seconds=idx * 60),
            {
                "logsource": "auth",
                "event_type": "login_failure",
                "username": user,
                "source_ip": "192.0.2.10",
                "geo_velocity_kmh": 0,
                "asn_risk": "low",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    # Benign spread-out failures outside 10-min window (6 users, 15 min apart)
    for idx, user in enumerate(NORMAL_USERS[10:16]):
        add_event(
            BASE_TIME + timedelta(minutes=700 + idx * 15),
            {
                "logsource": "auth",
                "event_type": "login_failure",
                "username": user,
                "source_ip": "192.0.2.15",
                "geo_velocity_kmh": 0,
                "asn_risk": "low",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    # Benign fast travel on trusted VPN (asn_risk=low) and local high-risk ISP (velocity=18)
    add_event(
        BASE_TIME + timedelta(minutes=540),
        {
            "logsource": "auth",
            "event_type": "login_success",
            "username": "carlos.ruiz",
            "source_ip": "192.0.2.25",
            "geo_velocity_kmh": 980,
            "asn_risk": "low",
            "is_attack": False,
            "attack_scenario": None,
        },
    )
    add_event(
        BASE_TIME + timedelta(minutes=555),
        {
            "logsource": "auth",
            "event_type": "login_success",
            "username": "elena.vega",
            "source_ip": "198.51.100.12",
            "geo_velocity_kmh": 18,
            "asn_risk": "high",
            "is_attack": False,
            "attack_scenario": None,
        },
    )

    # Benign MFA denials below threshold (4 < 6) and spaced beyond 5-min window
    for idx in range(4):
        add_event(
            BASE_TIME + timedelta(minutes=340, seconds=idx * 35),
            {
                "logsource": "auth",
                "event_type": "mfa_push_denied",
                "username": "diego.torres",
                "source_ip": "192.0.2.30",
                "is_attack": False,
                "attack_scenario": None,
            },
        )
    for idx in range(7):
        add_event(
            BASE_TIME + timedelta(minutes=760 + idx * 12),
            {
                "logsource": "auth",
                "event_type": "mfa_push_denied",
                "username": "sofia.mendez",
                "source_ip": "192.0.2.31",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    # Benign long readable domain (low entropy, hyphenated) and short random subdomain
    for offset_min, domain in [
        (315, "estados-cuenta-clientes-corporativos-archivo-mensual.banco-core.example"),
        (880, "a8f3k9m2p5x7q1.cdn-assets.example"),
    ]:
        sub = domain.split(".")[0]
        add_event(
            BASE_TIME + timedelta(minutes=offset_min),
            {
                "logsource": "dns",
                "query_domain": domain,
                "query_length": len(domain),
                "subdomain_entropy": shannon_entropy(sub),
                "source_ip": "192.0.2.50",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    # ------------------------------------------------------------------
    # 3. Normal background telemetry to reach target volume (~8,000)
    # ------------------------------------------------------------------
    remaining = max(0, total_events - len(raw_events))
    bg_cloudtrail = int(remaining * 0.22)
    bg_auth = int(remaining * 0.40)
    bg_dns = remaining - bg_cloudtrail - bg_auth

    for _ in range(bg_cloudtrail):
        ts = BASE_TIME + timedelta(seconds=rng.randint(0, 86399))
        add_event(
            ts,
            {
                "logsource": "cloudtrail",
                "event_name": rng.choice(BENIGN_CT_EVENTS),
                "username": rng.choice(NORMAL_USERS),
                "source_ip": f"192.0.2.{rng.randint(100, 240)}",
                "policy_arn": "arn:aws:iam::aws:policy/ReadOnlyAccess",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    for idx in range(bg_auth):
        ts = BASE_TIME + timedelta(seconds=rng.randint(0, 86399))
        roll = rng.random()
        if roll < 0.72:
            ev_type = "login_success"
            src_ip = f"192.0.2.{rng.randint(100, 240)}"
        elif roll < 0.96:
            ev_type = "mfa_push_approved"
            src_ip = f"192.0.2.{rng.randint(100, 240)}"
        else:
            # Sparse isolated login failures across distinct background IPs.
            ev_type = "login_failure"
            src_ip = f"198.51.100.{100 + (idx % 140)}"
        add_event(
            ts,
            {
                "logsource": "auth",
                "event_type": ev_type,
                "username": rng.choice(NORMAL_USERS),
                "source_ip": src_ip,
                "geo_velocity_kmh": rng.randint(0, 160),
                "asn_risk": "low",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    for _ in range(bg_dns):
        ts = BASE_TIME + timedelta(seconds=rng.randint(0, 86399))
        domain = rng.choice(BENIGN_DOMAINS)
        sub = domain.split(".")[0]
        add_event(
            ts,
            {
                "logsource": "dns",
                "query_domain": domain,
                "query_length": len(domain),
                "subdomain_entropy": shannon_entropy(sub),
                "source_ip": f"192.0.2.{rng.randint(100, 240)}",
                "is_attack": False,
                "attack_scenario": None,
            },
        )

    raw_events.sort(key=lambda item: item[0])
    events: list[dict[str, Any]] = []
    for seq, (_, record) in enumerate(raw_events, start=1):
        record["event_id"] = f"EVT-{seq:05d}"
        events.append(record)

    return events


def write_events_jsonl(events: list[dict[str, Any]], output_path: Path) -> Path:
    """Write synthetic events to a newline-delimited JSON file."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as handle:
        for ev in events:
            handle.write(json.dumps(ev, ensure_ascii=False) + "\n")
    return output_path
