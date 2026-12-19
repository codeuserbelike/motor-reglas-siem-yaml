"""CLI entry point for the Sigma-inspired YAML SIEM Detection-as-Code engine."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from src.charts import generate_all_charts
from src.generate_events import SEED, TARGET_EVENTS, generate_synthetic_events, write_events_jsonl
from src.html_report import write_html_report
from src.rule_engine import compute_metrics, evaluate_events, load_events, load_rules

ROOT_DIR = Path(__file__).resolve().parent
DEFAULT_RULES_DIR = ROOT_DIR / "rules"
DEFAULT_EVENTS_FILE = ROOT_DIR / "data" / "raw" / "eventos_siem.jsonl"
DEFAULT_SUMMARY_FILE = ROOT_DIR / "reports" / "resumen_siem.json"
DEFAULT_CHARTS_DIR = ROOT_DIR / "docs" / "img"
DEFAULT_HTML_REPORT = ROOT_DIR / "output" / "reporte_siem_yaml.html"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Motor de Reglas SIEM en YAML (Detection-as-Code)."
    )
    parser.add_argument(
        "--rules-dir",
        type=Path,
        default=DEFAULT_RULES_DIR,
        help="Directorio con reglas YAML (por defecto: rules/).",
    )
    parser.add_argument(
        "--events-file",
        type=Path,
        default=None,
        help="Archivo JSONL de telemetria; si se omite, genera telemetria sintetica.",
    )
    parser.add_argument(
        "--validate-only",
        action="store_true",
        help="Valida unicamente el esquema de las reglas YAML y termina.",
    )
    parser.add_argument(
        "--summary-out",
        type=Path,
        default=DEFAULT_SUMMARY_FILE,
        help="Ruta del resumen JSON de metricas.",
    )
    parser.add_argument(
        "--charts-dir",
        type=Path,
        default=DEFAULT_CHARTS_DIR,
        help="Directorio de salida para graficos PNG.",
    )
    parser.add_argument(
        "--html-out",
        type=Path,
        default=DEFAULT_HTML_REPORT,
        help="Ruta de salida para el reporte SOC HTML.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # 1. Validate & load YAML rules.
    try:
        rules = load_rules(args.rules_dir)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[ERROR] {exc}", file=sys.stderr)
        return 1

    print(f"[OK] {len(rules)} reglas YAML validadas en {args.rules_dir}")
    if args.validate_only:
        return 0

    # 2. Generate synthetic telemetry (or load provided JSONL file).
    if args.events_file is None:
        events_path = DEFAULT_EVENTS_FILE
        events = generate_synthetic_events(total_events=TARGET_EVENTS, seed=SEED)
        write_events_jsonl(events, events_path)
        print(f"[OK] {len(events):,} eventos sinteticos generados en {events_path}")
    else:
        events_path = args.events_file
        if not events_path.exists():
            print(f"[ERROR] Archivo de eventos no encontrado: {events_path}", file=sys.stderr)
            return 1
        events = load_events(events_path)
        print(f"[OK] {len(events):,} eventos cargados desde {events_path}")

    # 3. Evaluate rules and compute metrics.
    alerts = evaluate_events(rules, events)
    summary = compute_metrics(rules, events, alerts)

    args.summary_out.parent.mkdir(parents=True, exist_ok=True)
    args.summary_out.write_text(
        json.dumps(summary, indent=2, ensure_ascii=False),
        encoding="utf-8",
    )
    print(f"[OK] Resumen JSON guardado en {args.summary_out}")

    # 4. Generate charts and HTML report.
    chart_paths = generate_all_charts(summary, events, alerts, args.charts_dir)
    print(f"[OK] {len(chart_paths)} graficos PNG generados en {args.charts_dir}")

    report_path = write_html_report(summary, alerts, args.html_out)
    print(f"[OK] Reporte HTML SOC generado en {report_path}")

    ev = summary["evaluation"]
    print(
        f"[RESUMEN] Alertas: {summary['total_alerts']} | "
        f"Precision: {ev['precision']*100:.1f}% | "
        f"Recall: {ev['recall']*100:.1f}% | "
        f"FPR: {ev['false_positive_rate']*100:.2f}%"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
