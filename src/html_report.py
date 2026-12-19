"""Dark-mode, XSS-escaped HTML SOC detection report generator."""

from __future__ import annotations

import html
from pathlib import Path
from typing import Any


def _esc(value: Any) -> str:
    """Strictly HTML-escape any dynamic value to prevent XSS."""
    return html.escape(str(value), quote=True)


def _severity_badge(severity: str) -> str:
    safe_sev = _esc(severity)
    css_class = {
        "CRITICAL": "badge-critical",
        "HIGH": "badge-high",
        "MEDIUM": "badge-medium",
        "LOW": "badge-low",
    }.get(severity, "badge-low")
    return f'<span class="badge {css_class}">{safe_sev}</span>'


def render_html_report(summary: dict[str, Any], alerts: list[dict[str, Any]]) -> str:
    """Render a standalone dark-mode HTML SOC report with strict output escaping."""
    ev = summary["evaluation"]

    tactic_rows = []
    for tactic, info in summary["mitre_tactics"].items():
        techs = ", ".join(info["techniques"])
        tactic_rows.append(
            "<tr>"
            f"<td><strong>{_esc(tactic)}</strong></td>"
            f"<td><code>{_esc(techs)}</code></td>"
            f"<td>{_esc(info['rules_count'])}</td>"
            f"<td>{_esc(info['alerts_count'])}</td>"
            "</tr>"
        )

    rule_rows = []
    for rule in summary["rules"]:
        rule_rows.append(
            "<tr>"
            f"<td><code>{_esc(rule['rule_id'])}</code></td>"
            f"<td>{_esc(rule['title'])}</td>"
            f"<td>{_severity_badge(rule['severity'])}</td>"
            f"<td>{_esc(rule['logsource'])}</td>"
            f"<td>{_esc(rule['tactic'])} (<code>{_esc(rule['technique_id'])}</code>)</td>"
            f"<td>{_esc(rule['type'])}</td>"
            f"<td><strong>{_esc(rule['alert_count'])}</strong></td>"
            "</tr>"
        )

    alert_rows = []
    for alert in alerts:
        mitre = alert.get("mitre", {})
        alert_rows.append(
            "<tr>"
            f"<td><code>{_esc(alert.get('alert_id', ''))}</code></td>"
            f"<td>{_esc(alert.get('timestamp', ''))}</td>"
            f"<td>{_severity_badge(str(alert.get('severity', 'LOW')))}</td>"
            f"<td><code>{_esc(alert.get('rule_id', ''))}</code> {_esc(alert.get('title', ''))}</td>"
            f"<td><code>{_esc(alert.get('entity', ''))}</code></td>"
            f"<td>{_esc(mitre.get('tactic', ''))} (<code>{_esc(mitre.get('technique_id', ''))}</code>)</td>"
            f"<td>{_esc(alert.get('event_count', 1))}</td>"
            f"<td>{_esc(alert.get('remediation', ''))}</td>"
            "</tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Reporte SOC - Motor de Reglas SIEM YAML</title>
  <style>
    :root {{
      --bg: #0f172a;
      --panel: #1e293b;
      --border: #334155;
      --text: #f8fafc;
      --muted: #94a3b8;
      --accent: #38bdf8;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 28px;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      line-height: 1.5;
    }}
    .container {{ max-width: 1280px; margin: 0 auto; }}
    header {{
      border-bottom: 1px solid var(--border);
      padding-bottom: 16px;
      margin-bottom: 24px;
    }}
    h1 {{ margin: 0 0 6px; font-size: 1.75rem; }}
    h2 {{ margin: 28px 0 12px; font-size: 1.2rem; color: var(--accent); }}
    .subtitle {{ color: var(--muted); font-size: 0.95rem; margin: 0; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .kpi {{
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 16px;
    }}
    .kpi-label {{ color: var(--muted); font-size: 0.82rem; text-transform: uppercase; }}
    .kpi-value {{ font-size: 1.6rem; font-weight: 700; margin-top: 4px; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 10px;
      overflow: hidden;
      font-size: 0.9rem;
    }}
    th, td {{
      padding: 10px 12px;
      text-align: left;
      border-bottom: 1px solid var(--border);
      vertical-align: top;
    }}
    th {{ background: #162033; color: var(--muted); font-weight: 600; }}
    tr:last-child td {{ border-bottom: none; }}
    code {{
      background: #0b1220;
      padding: 2px 6px;
      border-radius: 4px;
      color: #7dd3fc;
      font-size: 0.84rem;
    }}
    .badge {{
      display: inline-block;
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 0.76rem;
      font-weight: 700;
      letter-spacing: 0.03em;
    }}
    .badge-critical {{ background: #7f1d1d; color: #fecaca; }}
    .badge-high {{ background: #7c2d12; color: #fed7aa; }}
    .badge-medium {{ background: #713f12; color: #fef08a; }}
    .badge-low {{ background: #0c4a6e; color: #bae6fd; }}
    footer {{
      margin-top: 32px;
      padding-top: 14px;
      border-top: 1px solid var(--border);
      color: var(--muted);
      font-size: 0.85rem;
    }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <h1>Reporte SOC: Motor de Reglas SIEM (Detection-as-Code YAML)</h1>
      <p class="subtitle">Telemetria sintetica bancaria (RFC 5737 / .example) &bull; Cobertura MITRE ATT&amp;CK</p>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Eventos Analizados</div>
        <div class="kpi-value">{_esc(f"{summary['total_events']:,}")}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Reglas YAML Activas</div>
        <div class="kpi-value">{_esc(summary['total_rules'])}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Alertas Correlacionadas</div>
        <div class="kpi-value">{_esc(summary['total_alerts'])}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Precision / Recall</div>
        <div class="kpi-value">{_esc(f"{ev['precision']*100:.1f}% / {ev['recall']*100:.1f}%")}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Tasa de Falsos Positivos</div>
        <div class="kpi-value">{_esc(f"{ev['false_positive_rate']*100:.2f}%")}</div>
      </div>
    </section>

    <h2>Cobertura MITRE ATT&amp;CK</h2>
    <table>
      <thead>
        <tr>
          <th>Tactica Principal</th>
          <th>Tecnicas</th>
          <th>Reglas</th>
          <th>Alertas</th>
        </tr>
      </thead>
      <tbody>
        {''.join(tactic_rows)}
      </tbody>
    </table>

    <h2>Resumen por Regla de Deteccion</h2>
    <table>
      <thead>
        <tr>
          <th>ID</th>
          <th>Regla</th>
          <th>Severidad</th>
          <th>Fuente</th>
          <th>MITRE ATT&amp;CK</th>
          <th>Modo</th>
          <th>Alertas</th>
        </tr>
      </thead>
      <tbody>
        {''.join(rule_rows)}
      </tbody>
    </table>

    <h2>Cola de Alertas Correlacionadas</h2>
    <table>
      <thead>
        <tr>
          <th>Alerta</th>
          <th>Timestamp (UTC)</th>
          <th>Severidad</th>
          <th>Regla</th>
          <th>Entidad</th>
          <th>MITRE</th>
          <th>Eventos</th>
          <th>Remediacion</th>
        </tr>
      </thead>
      <tbody>
        {''.join(alert_rows)}
      </tbody>
    </table>

    <footer>
      Generado offline con datos sinteticos (RFC 5737 / .example). Sin trafico real ni indicadores productivos.
    </footer>
  </div>
</body>
</html>
"""


def write_html_report(
    summary: dict[str, Any],
    alerts: list[dict[str, Any]],
    output_path: Path,
) -> Path:
    """Write the rendered dark-mode SOC HTML report to disk."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(render_html_report(summary, alerts), encoding="utf-8")
    return output_path
