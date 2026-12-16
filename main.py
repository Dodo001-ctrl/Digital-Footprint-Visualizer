"""Command-line entry point for Digital Footprint Visualizer."""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

from src import parser, reporter, scanner


def safe_filename(value: str) -> str:
    """Create a filesystem-safe report stem without using raw input as a path."""
    stem = re.sub(r"[^A-Za-z0-9_-]+", "_", value.strip()).strip("_-")
    return (stem[:48] or "scan")


def build_argument_parser() -> argparse.ArgumentParser:
    cli = argparse.ArgumentParser(
        description="Check selected public digital-footprint signals for an email or username."
    )
    cli.add_argument("target", help="Email address or platform username to check.")
    cli.add_argument(
        "--consent",
        action="store_true",
        help="Confirm the target is yours or you have explicit permission to check it.",
    )
    cli.add_argument(
        "--output-dir",
        default="output",
        help="Directory for generated reports (default: output).",
    )
    cli.add_argument("--timeout", type=float, default=8.0, help="HTTP timeout in seconds (default: 8).")
    cli.add_argument("--no-chart", action="store_true", help="Skip PNG visualization generation.")
    return cli


def main() -> int:
    args = build_argument_parser().parse_args()
    if not args.consent:
        print("Permission required: use --consent only for your own data or a target you are authorised to assess.")
        return 2
    if args.timeout <= 0:
        print("Error: --timeout must be greater than zero.")
        return 2

    try:
        target_type = scanner.classify_target(args.target)
    except ValueError as exc:
        print(f"Error: {exc}")
        return 2

    print(f"[+] Digital Footprint Visualizer — checking {target_type}: {args.target}")
    if target_type == "email":
        print("[i] XposedOrNot receives the email address over HTTPS; its public email-check endpoint does not require an API key.")
    else:
        print("[i] Checking public GitHub and Reddit profile endpoints. Reddit may restrict automated lookups.")

    raw_results = scanner.scan_target(
        args.target,
        timeout=args.timeout,
    )
    report = parser.structure_data(args.target.strip(), raw_results)
    parser.calculate_risk_score(report)

    output_dir = Path(args.output_dir).expanduser()
    output_dir.mkdir(parents=True, exist_ok=True)
    stem = safe_filename(args.target)
    json_path = output_dir / f"{stem}_report.json"
    text_path = output_dir / f"{stem}_summary.txt"

    json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    summary = reporter.write_summary_report(report)
    text_path.write_text(summary, encoding="utf-8")

    print(f"[+] JSON report: {json_path}")
    print(f"[+] Text summary: {text_path}")
    if not args.no_chart:
        chart_path = output_dir / f"{stem}_visualization.png"
        reporter.generate_visualization(report, chart_path)
        print(f"[+] Visualization: {chart_path}")

    print("\n" + summary)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
