"""
Centralized 5-tier Risk Assessment Engine for AutoShield Pakistan.

Provides deterministic, explainable severity classification and cyber hygiene
posture calculation across all auditing modules. Scores produced here are
AutoShield operational priority metrics on a 0.0–10.0 finding scale and 0–100
host posture scale; they are explicitly NOT official FIRST CVSS v3/v4 scores.
"""
from __future__ import annotations

from typing import Any

SEVERITY_LEVELS: tuple[str, ...] = (
    "CRITICAL",
    "HIGH",
    "MEDIUM",
    "LOW",
    "INFORMATIONAL",
)

SEVERITY_WEIGHTS: dict[str, int] = {
    "CRITICAL": 25,
    "HIGH": 10,
    "MEDIUM": 4,
    "LOW": 1,
    "INFORMATIONAL": 0,
}

CATEGORY_BASE_WEIGHTS: dict[str, float] = {
    "network": 1.2,
    "system": 1.1,
    "password": 1.1,
    "software": 1.15,
    "browser": 0.95,
    "malware": 1.25,
}

RISK_SCORING_METHODOLOGY: dict[str, Any] = {
    "name": "AutoShield Cyber Hygiene Risk Model v1.0",
    "is_official_cvss": False,
    "disclaimer": (
        "AutoShield risk scores (0.0–10.0) and Cyber Hygiene Posture scores (0–100) "
        "are internal triage indicators combining exposure context, protocol risk, "
        "and policy impact. They do not represent official FIRST CVSS scores."
    ),
    "severity_bands": {
        "CRITICAL": "9.0 – 10.0 (Immediate action required; cleartext auth, critical RCE CVE, or unauthenticated network exposure)",
        "HIGH": "7.0 – 8.9 (Prompt remediation needed; disabled firewall, high CVE, or wildcard database listener)",
        "MEDIUM": "4.0 – 6.9 (Moderate hygiene gap; outdated baseline policy, deprecated library, or medium extension scope)",
        "LOW": "1.0 – 3.9 (Low exposure; defense-in-depth hardening recommended)",
        "INFORMATIONAL": "0.0 – 0.9 (Informational telemetry with no direct risk penalty)",
    },
    "posture_deductions": SEVERITY_WEIGHTS,
}


def normalize_severity(raw_severity: str | None) -> str:
    """Normalize arbitrary severity strings onto the canonical 5-tier taxonomy."""
    if not raw_severity:
        return "MEDIUM"
    cleaned = raw_severity.strip().upper()
    if cleaned in ("INFO", "INFORMATIONAL", "NONE"):
        return "INFORMATIONAL"
    if cleaned in SEVERITY_LEVELS:
        return cleaned
    return "MEDIUM"


def severity_from_score(score_10: float) -> str:
    """Map a numeric 0.0–10.0 AutoShield risk score to a canonical severity label."""
    if score_10 >= 9.0:
        return "CRITICAL"
    if score_10 >= 7.0:
        return "HIGH"
    if score_10 >= 4.0:
        return "MEDIUM"
    if score_10 >= 1.0:
        return "LOW"
    return "INFORMATIONAL"


def assess_finding_risk(
    category: str,
    title: str,
    raw_severity: str | None = None,
    base_score: float | None = None,
    evidence: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """
    Compute a normalized AutoShield finding risk score (0.0–10.0) and severity.

    Parameters
    ----------
    category:
        Module category (``network``, ``system``, ``password``, ``browser``, ``software``, ``malware``).
    title:
        Human-readable finding title.
    raw_severity:
        Optional initial severity hint supplied by an individual scanner.
    base_score:
        Optional initial score on either 0–10 or 0–100 scale.
    evidence:
        Structured technical evidence dict for contextual modifiers.
    """
    cat = (category or "system").strip().lower()
    ev = evidence or {}

    if base_score is not None:
        # Normalize 0-100 inputs cleanly down to 0-10
        score = float(base_score) / 10.0 if base_score > 10.0 else float(base_score)
    elif raw_severity:
        defaults = {
            "CRITICAL": 9.3,
            "HIGH": 7.8,
            "MEDIUM": 5.2,
            "LOW": 2.4,
            "INFORMATIONAL": 0.4,
        }
        score = defaults[normalize_severity(raw_severity)]
    else:
        score = 5.0

    # Evidence-driven contextual adjustments (additive within [0.0, 10.0])
    lower_title = (title or "").lower()
    rationale: list[str] = []

    if ev.get("scope") == "wildcard" or "0.0.0.0" in lower_title:
        score += 0.5
        rationale.append("Bound across all network interfaces (0.0.0.0/::).")

    if any(k in lower_title for k in ("telnet", "cleartext", "plaintext")):
        score = max(score, 9.2)
        rationale.append("Cleartext authentication/session exposure.")

    if ev.get("cves"):
        rationale.append(f"Matched {len(ev['cves'])} known CVE advisory record(s).")

    if ev.get("requires_admin"):
        rationale.append("Partial visibility due to non-elevated execution context.")

    cat_mult = CATEGORY_BASE_WEIGHTS.get(cat, 1.0)
    if cat_mult != 1.0 and base_score is None:
        score = score * cat_mult

    clamped_score = round(max(0.0, min(10.0, score)), 1)
    canonical_severity = (
        normalize_severity(raw_severity)
        if raw_severity and base_score is not None
        else severity_from_score(clamped_score)
    )

    if not rationale:
        rationale.append(
            f"Classified via {RISK_SCORING_METHODOLOGY['name']} for '{cat}' category."
        )

    return {
        "severity": canonical_severity,
        "risk_score": clamped_score,
        "scoring_model": RISK_SCORING_METHODOLOGY["name"],
        "is_official_cvss": False,
        "rationale": " ".join(rationale),
    }


def calculate_posture_score(
    critical: int,
    high: int,
    medium: int,
    low: int,
    total_scans: int,
) -> int | None:
    """
    Calculate an explainable Cyber Hygiene Posture Score (0–100).

    Returns ``None`` when ``total_scans == 0`` (empty state).
    Deductions: Critical -25, High -10, Medium -4, Low -1.
    """
    if total_scans == 0:
        return None

    penalty = (
        (critical * SEVERITY_WEIGHTS["CRITICAL"])
        + (high * SEVERITY_WEIGHTS["HIGH"])
        + (medium * SEVERITY_WEIGHTS["MEDIUM"])
        + (low * SEVERITY_WEIGHTS["LOW"])
    )
    return max(0, min(100, 100 - penalty))


def summarize_posture(findings: list[Any], total_scans: int) -> dict[str, Any]:
    """
    Aggregate unresolved findings into a full cyber hygiene posture report.

    Findings marked ``remediated`` or ``false_positive`` do not count toward
    active exposure penalties.
    """
    counts = {level: 0 for level in SEVERITY_LEVELS}
    active_count = 0
    resolved_count = 0

    for f in findings:
        status = getattr(f, "status", "open") if not isinstance(f, dict) else f.get("status", "open")
        sev_raw = getattr(f, "severity", "MEDIUM") if not isinstance(f, dict) else f.get("severity", "MEDIUM")
        sev = normalize_severity(sev_raw)

        if status in ("remediated", "false_positive"):
            resolved_count += 1
            continue

        active_count += 1
        counts[sev] = counts.get(sev, 0) + 1

    posture = calculate_posture_score(
        critical=counts["CRITICAL"],
        high=counts["HIGH"],
        medium=counts["MEDIUM"],
        low=counts["LOW"],
        total_scans=total_scans,
    )

    return {
        "posture_score": posture,
        "counts": counts,
        "active_findings": active_count,
        "resolved_findings": resolved_count,
        "methodology": RISK_SCORING_METHODOLOGY["name"],
        "is_official_cvss": False,
    }
