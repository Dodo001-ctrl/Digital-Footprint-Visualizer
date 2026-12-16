"""Normalize scan results and calculate a transparent exposure indicator."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

BREACH_WEIGHT = 15
PROFILE_WEIGHT = 5
MAX_BREACH_POINTS = 60
MAX_PROFILE_POINTS = 20


def structure_data(target: str, raw_results: dict[str, Any]) -> dict[str, Any]:
    """Create a stable, JSON-serializable report structure."""
    breaches = raw_results.get("breaches", {})
    profiles = raw_results.get("profiles", {})
    breach_details = breaches.get("details", [])
    confirmed_profiles = {
        name: result
        for name, result in profiles.items()
        if result.get("status") == "found"
    }

    checked = []
    skipped = []
    errors = []
    if breaches.get("status") in {"found", "clear"}:
        checked.append("xposedornot")
    elif breaches.get("status") not in {"not_applicable"}:
        errors.append("xposedornot")

    for platform, result in profiles.items():
        if result.get("status") in {"found", "not_found"}:
            checked.append(platform)
        else:
            errors.append(platform)

    report = {
        "project": "Digital Footprint Visualizer",
        "target": target,
        "target_type": raw_results.get("target_type", "unknown"),
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "scan_coverage": {
            "checked_sources": checked,
            "skipped_sources": skipped,
            "error_sources": errors,
            "status": "complete" if not skipped and not errors else "partial",
        },
        "data_categories": {
            "breaches": {
                "provider": breaches.get("provider", "XposedOrNot"),
                "status": breaches.get("status", "unknown"),
                "count": len(breach_details),
                "details": breach_details,
                "message": breaches.get("message", "No status message returned."),
            },
            "social_profiles": {
                "status": "checked" if profiles else "not_scanned",
                "count": len(confirmed_profiles),
                "details": confirmed_profiles,
                "all_results": profiles,
            },
        },
    }
    return report


def calculate_risk_score(structured_data: dict[str, Any]) -> int | None:
    """Calculate a bounded exposure indicator; return None when nothing was checked.

    This is a project-defined triage heuristic, not a probability or a formal
    security/risk assessment. Points are intentionally capped per category.
    """
    coverage = structured_data.get("scan_coverage", {})
    if not coverage.get("checked_sources"):
        structured_data["exposure_score"] = None
        structured_data["exposure_level"] = "UNKNOWN"
        return None

    categories = structured_data["data_categories"]
    breach_count = categories["breaches"]["count"]
    profile_count = categories["social_profiles"]["count"]
    breach_points = min(breach_count * BREACH_WEIGHT, MAX_BREACH_POINTS)
    profile_points = min(profile_count * PROFILE_WEIGHT, MAX_PROFILE_POINTS)
    score = min(breach_points + profile_points, 100)

    if score >= 50:
        level = "CRITICAL"
    elif score >= 25:
        level = "HIGH"
    elif score >= 10:
        level = "MODERATE"
    else:
        level = "LOW"

    structured_data["exposure_score"] = score
    structured_data["exposure_level"] = level
    structured_data["scoring"] = {
        "breach_points": breach_points,
        "profile_points": profile_points,
        "formula": f"min({breach_count} x {BREACH_WEIGHT}, {MAX_BREACH_POINTS}) + min({profile_count} x {PROFILE_WEIGHT}, {MAX_PROFILE_POINTS})",
        "note": "Heuristic indicator for project demonstration; not a probability or formal risk assessment.",
    }
    return score
