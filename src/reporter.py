"""Generate readable text and chart outputs from a structured report."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt


def write_summary_report(report: dict[str, Any]) -> str:
    """Return a human-readable summary of findings and scan coverage."""
    lines = [
        "DIGITAL FOOTPRINT VISUALIZER",
        "=" * 34,
        f"Target: {report['target']}",
        f"Target type: {report['target_type']}",
        f"Generated (UTC): {report['generated_at']}",
        f"Scan coverage: {report['scan_coverage']['status'].upper()}",
    ]

    score = report.get("exposure_score")
    level = report.get("exposure_level", "UNKNOWN")
    if score is None:
        lines.append("Exposure indicator: UNKNOWN (no source returned a usable result)")
    else:
        lines.append(f"Exposure indicator: {score}/80 ({level})")

    lines.extend(["", "BREACH CHECK", "------------"])
    breaches = report["data_categories"]["breaches"]
    lines.append(f"Provider: {breaches.get('provider', 'XposedOrNot')}")
    lines.append(f"Status: {breaches['status']}")
    lines.append(breaches["message"])
    if breaches["details"]:
        for name in breaches["details"]:
            lines.append(f"  - {name}")

    lines.extend(["", "PUBLIC PROFILE CHECKS", "---------------------"])
    profiles = report["data_categories"]["social_profiles"]["all_results"]
    if not profiles:
        lines.append("No username profile checks were performed.")
    for platform, result in profiles.items():
        lines.append(f"{platform.title()}: {result.get('status', 'unknown')} — {result.get('message', '')}")
        if result.get("status") == "found" and result.get("url"):
            lines.append(f"  URL: {result['url']}")

    lines.extend(["", "SCAN COVERAGE", "-------------"])
    coverage = report["scan_coverage"]
    lines.append(f"Checked: {', '.join(coverage['checked_sources']) or 'none'}")
    lines.append(f"Skipped: {', '.join(coverage['skipped_sources']) or 'none'}")
    lines.append(f"Errors: {', '.join(coverage['error_sources']) or 'none'}")
    lines.extend([
        "",
        "IMPORTANT",
        "---------",
        "This report reflects only the services checked and the data they made publicly available.",
        "A missing result does not prove that no exposure exists. The exposure indicator is a",
        "simple project heuristic, not a probability or a formal security assessment.",
    ])
    return "\n".join(lines) + "\n"


def generate_visualization(report: dict[str, Any], output_path: str | Path) -> bool:
    """Save a bar chart of confirmed findings; return False if nothing was found."""
    categories = report["data_categories"]
    labels = ["Breaches", "Public profiles"]
    values = [categories["breaches"]["count"], categories["social_profiles"]["count"]]

    fig, ax = plt.subplots(figsize=(8, 4.8))
    bars = ax.bar(labels, values)
    ax.set_ylabel("Confirmed findings")
    ax.set_title("Digital Footprint Findings")
    ax.set_ylim(0, max(values + [1]) * 1.25)
    ax.grid(axis="y", linestyle="--", alpha=0.3)
    ax.set_axisbelow(True)
    for bar, value in zip(bars, values):
        ax.text(bar.get_x() + bar.get_width() / 2, bar.get_height() + 0.04, str(value), ha="center", va="bottom")

    score = report.get("exposure_score")
    level = report.get("exposure_level", "UNKNOWN")
    score_text = "Unknown" if score is None else f"{score}/80 ({level})"
    fig.text(0.5, 0.02, f"Target: {report['target']}  |  Exposure indicator: {score_text}", ha="center", fontsize=9)
    fig.tight_layout(rect=(0, 0.08, 1, 1))
    destination = Path(output_path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(destination, dpi=160, bbox_inches="tight")
    plt.close(fig)
    return any(values)
