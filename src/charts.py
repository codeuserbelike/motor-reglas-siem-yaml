"""Matplotlib chart generators for SIEM detection telemetry and MITRE coverage."""

from __future__ import annotations

from collections import Counter
from datetime import datetime
import os
from pathlib import Path
import tempfile
from typing import Any

os.environ.setdefault("MPLCONFIGDIR", tempfile.gettempdir())

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import Patch
from matplotlib.ticker import MaxNLocator

BG_DARK = "#0f172a"
PANEL_DARK = "#1e293b"
GRID_COLOR = "#334155"
TEXT_LIGHT = "#f8fafc"
TEXT_MUTED = "#94a3b8"

SEV_COLORS = {
    "CRITICAL": "#ef4444",
    "HIGH": "#f97316",
    "MEDIUM": "#eab308",
    "LOW": "#38bdf8",
}


def _apply_dark_style(fig: Any, ax: Any) -> None:
    fig.patch.set_facecolor(BG_DARK)
    ax.set_facecolor(PANEL_DARK)
    ax.tick_params(colors=TEXT_LIGHT, labelsize=9.5)
    for spine in ax.spines.values():
        spine.set_color(GRID_COLOR)
    ax.grid(color=GRID_COLOR, linestyle="--", linewidth=0.6, alpha=0.5)
    ax.set_axisbelow(True)


def generate_all_charts(
    summary: dict[str, Any],
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    output_dir: Path,
) -> list[Path]:
    """Generate the three SOC PNG visualizations into output_dir."""
    output_dir.mkdir(parents=True, exist_ok=True)
    paths = [
        _chart_alerts_by_rule(summary, output_dir / "01_alertas_por_regla_severidad.png"),
        _chart_mitre_coverage(summary, output_dir / "02_cobertura_mitre_attack.png"),
        _chart_incident_timeline(events, alerts, output_dir / "03_timeline_incidentes_siem.png"),
    ]
    return paths


def _chart_alerts_by_rule(summary: dict[str, Any], out_path: Path) -> Path:
    rules = list(reversed(summary["rules"]))
    labels = [f"{r['rule_id']}  |  {r['title']}" for r in rules]
    counts = [r["alert_count"] for r in rules]
    colors = [SEV_COLORS.get(r["severity"], "#38bdf8") for r in rules]

    fig, ax = plt.subplots(figsize=(11.5, 5.6), dpi=150)
    _apply_dark_style(fig, ax)

    bars = ax.barh(labels, counts, color=colors, height=0.58, edgecolor="#0f172a")
    max_val = max(counts) if counts else 1
    ax.set_xlim(0, max_val * 1.22)

    for bar, rule in zip(bars, rules):
        width = bar.get_width()
        ax.text(
            width + max_val * 0.02,
            bar.get_y() + bar.get_height() / 2,
            f"{int(width)} ({rule['severity']})",
            va="center",
            ha="left",
            color=TEXT_LIGHT,
            fontsize=9.5,
            fontweight="bold",
        )

    ev = summary["evaluation"]
    ax.set_xlabel("Alertas Correlacionadas Generadas", color=TEXT_LIGHT, fontsize=10.5, labelpad=8)
    fig.suptitle(
        "Alertas SIEM por Regla YAML y Severidad",
        color=TEXT_LIGHT,
        fontsize=13.5,
        fontweight="bold",
        y=0.96,
    )
    fig.text(
        0.5,
        0.895,
        (
            f"Eventos analizados: {summary['total_events']:,}  |  Alertas: {summary['total_alerts']}  |  "
            f"Precision: {ev['precision']*100:.1f}%  |  Recall: {ev['recall']*100:.1f}%  |  "
            f"FPR: {ev['false_positive_rate']*100:.2f}%"
        ),
        ha="center",
        color=TEXT_MUTED,
        fontsize=9.5,
    )

    legend_handles = [
        Patch(facecolor=SEV_COLORS[s], label=s) for s in ("CRITICAL", "HIGH", "MEDIUM")
    ]
    ax.legend(
        handles=legend_handles,
        loc="lower right",
        facecolor=BG_DARK,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_LIGHT,
        fontsize=9,
    )

    plt.tight_layout(rect=(0, 0, 1, 0.86))
    fig.savefig(out_path, facecolor=BG_DARK)
    plt.close(fig)
    return out_path


def _chart_mitre_coverage(summary: dict[str, Any], out_path: Path) -> Path:
    tactics = list(summary["mitre_tactics"].keys())
    rule_counts = [summary["mitre_tactics"][t]["rules_count"] for t in tactics]
    alert_counts = [summary["mitre_tactics"][t]["alerts_count"] for t in tactics]
    tech_labels = [", ".join(summary["mitre_tactics"][t]["techniques"]) for t in tactics]

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11.5, 4.9), dpi=150)
    fig.patch.set_facecolor(BG_DARK)
    _apply_dark_style(fig, ax1)
    _apply_dark_style(fig, ax2)

    palette = ["#38bdf8", "#a855f7", "#f97316"]
    bar_colors = [palette[i % len(palette)] for i in range(len(tactics))]

    b1 = ax1.bar(tactics, rule_counts, color=bar_colors, width=0.52, edgecolor=BG_DARK)
    ax1.set_ylim(0, max(rule_counts or [1]) + 1.2)
    ax1.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax1.set_ylabel("Reglas YAML Activas", color=TEXT_LIGHT, fontsize=10)
    ax1.set_title("Reglas por Tactica MITRE ATT&CK", color=TEXT_LIGHT, fontsize=11.5, fontweight="bold")
    for bar, tech in zip(b1, tech_labels):
        h = bar.get_height()
        ax1.text(
            bar.get_x() + bar.get_width() / 2,
            h + 0.08,
            f"{int(h)} reglas\n({tech})",
            ha="center",
            va="bottom",
            color=TEXT_LIGHT,
            fontsize=8.8,
            fontweight="bold",
        )

    b2 = ax2.bar(tactics, alert_counts, color=bar_colors, width=0.52, edgecolor=BG_DARK)
    max_a = max(alert_counts or [1])
    ax2.set_ylim(0, max_a * 1.25)
    ax2.set_ylabel("Alertas Disparadas", color=TEXT_LIGHT, fontsize=10)
    ax2.set_title("Detecciones por Tactica MITRE ATT&CK", color=TEXT_LIGHT, fontsize=11.5, fontweight="bold")
    for bar in b2:
        h = bar.get_height()
        ax2.text(
            bar.get_x() + bar.get_width() / 2,
            h + max_a * 0.03,
            f"{int(h)} alertas",
            ha="center",
            va="bottom",
            color=TEXT_LIGHT,
            fontsize=9.5,
            fontweight="bold",
        )

    fig.suptitle(
        "Cobertura MITRE ATT&CK (Categorias Tacticas Principales)",
        color=TEXT_LIGHT,
        fontsize=13.5,
        fontweight="bold",
        y=0.97,
    )
    plt.tight_layout(rect=(0, 0, 1, 0.92))
    fig.savefig(out_path, facecolor=BG_DARK)
    plt.close(fig)
    return out_path


def _chart_incident_timeline(
    events: list[dict[str, Any]],
    alerts: list[dict[str, Any]],
    out_path: Path,
) -> Path:
    hours = list(range(24))
    event_hours = Counter(
        datetime.fromisoformat(ev["timestamp"].replace("Z", "+00:00")).hour for ev in events
    )
    vol = [event_hours.get(h, 0) for h in hours]

    sev_hourly: dict[str, list[int]] = {
        sev: [0] * 24 for sev in ("CRITICAL", "HIGH", "MEDIUM")
    }
    for alert in alerts:
        hr = datetime.fromisoformat(alert["timestamp"].replace("Z", "+00:00")).hour
        sev = alert["severity"]
        if sev in sev_hourly:
            sev_hourly[sev][hr] += 1

    fig, (ax_top, ax_bot) = plt.subplots(
        2,
        1,
        figsize=(11.5, 6.0),
        dpi=150,
        sharex=True,
        gridspec_kw={"height_ratios": [1.35, 1.0]},
    )
    fig.patch.set_facecolor(BG_DARK)
    _apply_dark_style(fig, ax_top)
    _apply_dark_style(fig, ax_bot)

    bottom = [0] * 24
    for sev in ("MEDIUM", "HIGH", "CRITICAL"):
        vals = sev_hourly[sev]
        ax_top.bar(
            hours,
            vals,
            bottom=bottom,
            color=SEV_COLORS[sev],
            width=0.65,
            label=sev,
            edgecolor=BG_DARK,
        )
        bottom = [b + v for b, v in zip(bottom, vals)]

    ax_top.set_ylim(0, max(bottom or [1]) + 1.3)
    ax_top.yaxis.set_major_locator(MaxNLocator(integer=True))
    ax_top.set_ylabel("Alertas / Hora", color=TEXT_LIGHT, fontsize=10)
    ax_top.set_title(
        "Linea de Tiempo 24h: Alertas Correlacionadas vs Volumen de Telemetria",
        color=TEXT_LIGHT,
        fontsize=13,
        fontweight="bold",
        pad=12,
    )
    ax_top.legend(
        loc="upper right",
        facecolor=BG_DARK,
        edgecolor=GRID_COLOR,
        labelcolor=TEXT_LIGHT,
        fontsize=9,
    )

    ax_bot.fill_between(hours, vol, color="#38bdf8", alpha=0.22)
    ax_bot.plot(hours, vol, color="#38bdf8", linewidth=2.0, marker="o", markersize=3.5)
    ax_bot.set_ylabel("Eventos / Hora", color=TEXT_LIGHT, fontsize=10)
    ax_bot.set_xlabel("Hora UTC (2026-03-15)", color=TEXT_LIGHT, fontsize=10, labelpad=6)
    ax_bot.set_xticks(hours)
    ax_bot.set_xticklabels([f"{h:02d}h" for h in hours], fontsize=8.5)

    plt.tight_layout()
    fig.savefig(out_path, facecolor=BG_DARK)
    plt.close(fig)
    return out_path
