"""
Unit tests for the centralized Risk Assessment Engine.
"""
from __future__ import annotations

from app.modules.risk_engine.scorer import (
    RISK_SCORING_METHODOLOGY,
    assess_finding_risk,
    calculate_posture_score,
    normalize_severity,
    severity_from_score,
    summarize_posture,
)


def test_normalize_severity_handles_aliases():
    assert normalize_severity("info") == "INFORMATIONAL"
    assert normalize_severity("CRITICAL") == "CRITICAL"
    assert normalize_severity("unknown_tier") == "MEDIUM"


def test_severity_from_score_boundaries():
    assert severity_from_score(9.5) == "CRITICAL"
    assert severity_from_score(7.5) == "HIGH"
    assert severity_from_score(5.0) == "MEDIUM"
    assert severity_from_score(2.0) == "LOW"
    assert severity_from_score(0.2) == "INFORMATIONAL"


def test_assess_finding_risk_is_explicitly_non_cvss():
    assert RISK_SCORING_METHODOLOGY["is_official_cvss"] is False
    result = assess_finding_risk(
        category="network",
        title="Telnet cleartext listener exposed on 0.0.0.0:23",
        evidence={"scope": "wildcard", "port": 23},
    )
    assert result["severity"] == "CRITICAL"
    assert result["risk_score"] >= 9.0
    assert result["is_official_cvss"] is False


def test_calculate_posture_score_and_summarize_posture():
    assert calculate_posture_score(1, 1, 0, 0, total_scans=0) is None
    assert calculate_posture_score(1, 1, 1, 1, total_scans=1) == 60

    findings = [
        {"severity": "CRITICAL", "status": "open"},
        {"severity": "HIGH", "status": "remediated"},
        {"severity": "LOW", "status": "false_positive"},
        {"severity": "MEDIUM", "status": "open"},
    ]
    summary = summarize_posture(findings, total_scans=2)
    assert summary["active_findings"] == 2
    assert summary["resolved_findings"] == 2
    # Active deductions: 1*25 + 1*4 = 29 -> 71
    assert summary["posture_score"] == 71
