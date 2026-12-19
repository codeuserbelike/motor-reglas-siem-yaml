# Motor de Reglas SIEM en YAML (Detection-as-Code)

[![CI](https://github.com/codeuserbelike/motor-reglas-siem-yaml/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/motor-reglas-siem-yaml/actions/workflows/ci.yml)

Motor ligero de detección SIEM bajo el enfoque **Detection-as-Code**, inspirado en el estándar **Sigma**. Evalúa reglas declarativas en YAML con validación de esquema, correlación **stateless** y **stateful** (ventanas deslizantes) y mapeo a categorías tácticas principales de **MITRE ATT&CK** sobre telemetría bancaria sintética (**CloudTrail**, **Auth/Identidad** y **DNS/Proxy**).

## Arquitectura del Pipeline

```mermaid
flowchart LR
    A[Telemetría Sintética JSONL<br/>CloudTrail · Auth · DNS] --> B[Validador YAML<br/>yaml.safe_load + esquema]
    R[Reglas YAML<br/>rules/*.yml] --> B
    B --> C[Motor de Correlación<br/>Stateless + Ventana Deslizante]
    C --> D[Métricas JSON<br/>reports/resumen_siem.json]
    C --> E[Gráficos SOC PNG<br/>docs/img/*.png]
    C --> F[Reporte SOC HTML<br/>Dark Mode · XSS-Safe]
```

## Resultados y Cobertura MITRE ATT&CK

Evaluación sobre **8,000 eventos sintéticos** (incluyendo casos borde benignos para validar cero falsos positivos):

- **Alertas correlacionadas:** `33` (`7 CRITICAL`, `22 HIGH`, `4 MEDIUM`)
- **Precisión:** `100.0%` | **Recall:** `100.0%` | **FPR:** `0.00%` (83/83 eventos de ataque detectados, 0 falsos positivos)

| ID | Regla YAML | Fuente | Modo | Severidad | Táctica MITRE | Técnica | Alertas |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :---: |
| `SIEM-CT-001` | CloudTrail Audit Logging Disabled or Deleted | `cloudtrail` | Stateless | `CRITICAL` | Defense Evasion | `T1562` | 3 |
| `SIEM-CT-002` | IAM Administrative Policy Attached to User | `cloudtrail` | Stateless | `CRITICAL` | Persistence | `T1098` | 4 |
| `SIEM-AUTH-001` | Anomalous Geo-Velocity Login from High-Risk ASN | `auth` | Stateless | `HIGH` | Persistence | `T1078` | 6 |
| `SIEM-AUTH-002` | Multi-Account Password Spraying Activity | `auth` | Stateful (`distinct_count`) | `HIGH` | Credential Access | `T1110` | 4 |
| `SIEM-DNS-001` | High-Entropy Long Subdomain DNS Query | `dns` | Stateless | `HIGH` | Defense Evasion | `T1071` | 12 |
| `SIEM-AUTH-003` | Repeated MFA Push Rejections (MFA Fatigue) | `auth` | Stateful (`count`) | `MEDIUM` | Credential Access | `T1621` | 4 |

## Ejemplo de Regla Declarativa (`rules/auth_password_spray.yml`)

```yaml
id: SIEM-AUTH-002
title: Multi-Account Password Spraying Activity
status: stable
severity: HIGH
logsource:
  category: auth
  service: identity_provider
mitre:
  tactic: Credential Access
  technique_id: T1110
detection:
  conditions:
    - field: event_type
      operator: equals
      value: login_failure
  aggregation:
    mode: distinct_count
    group_by: source_ip
    distinct_field: username
    threshold: 5
    timeframe_minutes: 10
falsepositives:
  - Shared NAT egress gateways during enterprise credential rotations
remediation: Block or rate-limit the source IP at the identity edge and monitor targeted accounts for follow-on access.
```

## Visualizaciones SOC

![Alertas por Regla y Severidad](docs/img/01_alertas_por_regla_severidad.png)

![Cobertura MITRE ATT&CK](docs/img/02_cobertura_mitre_attack.png)

![Línea de Tiempo de Incidentes SIEM](docs/img/03_timeline_incidentes_siem.png)

## Ejecución Rápida

```bash
pip install -r requirements.txt

# 1. Validar esquema de reglas YAML (CI linting)
python main.py --validate-only

# 2. Ejecutar pruebas unitarias y anti-falsos positivos
python -m pytest -v

# 3. Ejecutar pipeline completo (telemetría -> alertas -> gráficos -> reporte HTML)
python main.py
```

Opciones CLI: `--rules-dir`, `--events-file` y `--validate-only`.

## Aviso de Datos Sintéticos

Este proyecto opera **100% offline** con telemetría sintética generada con semilla fija (`SEED = 42`), direcciones IP reservadas de documentación (**RFC 5737**: `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) y dominios ficticios `.example` (**RFC 2606**). No contiene tráfico real ni indicadores productivos.

## Licencia

MIT © 2026 Orlando Mo Chen
