"""
Offline advisory matcher for installed OS software and Python packages.

Cross-checks discovered inventory entries against a local JSON advisory
snapshot with explicit provenance (source name and last_updated date).
Clearly differentiates between a matched CVE vulnerability and a general
outdated/deprecated notice without making unsupported vulnerability claims.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

_DEFAULT_ADVISORY_PATH = Path(__file__).resolve().parent / "advisories.json"
_NUM_VERSION_RE = re.compile(r"\d+")


def parse_version_tuple(version_str: str) -> tuple[int, ...]:
    """
    Extract leading numeric version components for safe comparison.

    Returns an empty tuple when no numeric version components can be parsed.
    """
    if not version_str:
        return ()
    # Strip epoch or distribution revision suffixes where applicable
    cleaned = version_str.strip().split("+", 1)[0]
    parts = _NUM_VERSION_RE.findall(cleaned)
    if not parts:
        return ()
    return tuple(int(p) for p in parts[:4])


def is_version_below(installed: str, fixed: str) -> bool | None:
    """
    Compare *installed* against *fixed*.

    Returns ``True`` if ``installed < fixed``, ``False`` if ``installed >= fixed``,
    or ``None`` if either version string cannot be compared reliably.
    """
    v_inst = parse_version_tuple(installed)
    v_fix = parse_version_tuple(fixed)
    if not v_inst or not v_fix:
        return None

    max_len = max(len(v_inst), len(v_fix))
    padded_inst = v_inst + (0,) * (max_len - len(v_inst))
    padded_fix = v_fix + (0,) * (max_len - len(v_fix))
    return padded_inst < padded_fix


def load_advisory_feed(feed_path: Path | None = None) -> dict[str, Any]:
    """Load local JSON advisory database and preserve provenance metadata."""
    path = feed_path or _DEFAULT_ADVISORY_PATH
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return {
            "source": data.get("source", str(path.name)),
            "last_updated": data.get("last_updated", "Unknown"),
            "disclaimer": data.get(
                "disclaimer",
                "Offline advisory cache; verify latest upstream vendor bulletins.",
            ),
            "advisories": data.get("advisories", []),
            "feed_loaded": True,
        }
    except (OSError, json.JSONDecodeError) as exc:
        return {
            "source": f"Unavailable ({path.name})",
            "last_updated": "N/A",
            "disclaimer": f"Failed to load advisory snapshot: {exc}",
            "advisories": [],
            "feed_loaded": False,
        }


def match_inventory_against_advisories(
    os_items: list[dict[str, Any]],
    python_items: list[dict[str, Any]],
    feed_path: Path | None = None,
) -> dict[str, Any]:
    """
    Evaluate installed OS applications and Python packages against local advisories.

    Distinguishes three statuses per entry:
      - ``known_vulnerable``: matched a specific CVE/advisory below ``fixed_version``
      - ``outdated_warning``: marked deprecated or newer release known (no CVE matched)
      - ``no_advisory_matched``: no advisory hit in the local snapshot
    """
    feed = load_advisory_feed(feed_path)
    advisories_by_key: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for adv in feed["advisories"]:
        eco = str(adv.get("ecosystem", "")).lower()
        pkg = str(adv.get("package", "")).lower()
        advisories_by_key.setdefault((eco, pkg), []).append(adv)

    combined = list(os_items) + list(python_items)
    evaluated_items: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    status_counts = {
        "known_vulnerable": 0,
        "outdated_warning": 0,
        "no_advisory_matched": 0,
    }

    for entry in combined:
        name = str(entry.get("name", ""))
        version = str(entry.get("version", "Unknown"))
        eco = str(entry.get("ecosystem", "unknown")).lower()
        norm_name = name.lower()

        matched_advisories: list[dict[str, Any]] = []
        # Exact match or prefix match for Windows display names like "Git 2.44"
        candidates = advisories_by_key.get((eco, norm_name), [])
        if not candidates and eco == "windows":
            for (adv_eco, adv_pkg), adv_list in advisories_by_key.items():
                if adv_eco == "windows" and (
                    norm_name == adv_pkg or norm_name.startswith(f"{adv_pkg} ")
                ):
                    candidates.extend(adv_list)

        for adv in candidates:
            below = is_version_below(version, str(adv.get("fixed_version", "")))
            if below is True:
                matched_advisories.append(adv)

        if matched_advisories:
            # Take highest severity advisory for display
            sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
            matched_advisories.sort(key=lambda a: sev_order.get(a.get("severity", "MEDIUM"), 9))
            top = matched_advisories[0]

            advisory_status = "known_vulnerable"
            severity = top.get("severity", "HIGH")
            risk_score = float(top.get("risk_score", 7.0))
            cves = [a["cve_id"] for a in matched_advisories if a.get("cve_id")]
            remediation = top.get("remediation", f"Update {name} to >= {top.get('fixed_version')}.")
            note = f"{', '.join(cves)}: {top.get('summary', '')}"

            findings.append({
                "title": f"Known vulnerable {eco} package: {name} {version} ({', '.join(cves)})",
                "severity": severity,
                "risk_score": risk_score,
                "description": (
                    f"Installed version {version} of '{name}' is below fixed version "
                    f"{top.get('fixed_version')} ({top.get('cve_id')}). {top.get('summary', '')} "
                    f"[Intelligence: {feed['source']}, updated {feed['last_updated']}]"
                ),
                "affected_component": f"{eco}:{name}=={version}",
                "remediation": remediation,
                "evidence": {
                    "ecosystem": eco,
                    "installed_version": version,
                    "fixed_version": top.get("fixed_version"),
                    "cves": cves,
                    "advisory_source": feed["source"],
                    "advisory_last_updated": feed["last_updated"],
                },
            })
        elif entry.get("deprecated"):
            advisory_status = "outdated_warning"
            severity = "MEDIUM"
            risk_score = 5.5
            remediation = entry.get("deprecation_note", "Migrate to an actively maintained alternative.")
            note = entry.get("deprecation_note", "Marked deprecated/unmaintained.")
            findings.append({
                "title": f"Deprecated Python package: {name} ({version})",
                "severity": "MEDIUM",
                "risk_score": 5.5,
                "description": note,
                "affected_component": f"{eco}:{name}=={version}",
                "remediation": remediation,
                "evidence": {"installed_version": version, "reason": "deprecated_package"},
            })
        elif entry.get("latest_version") and is_version_below(version, entry["latest_version"]) is True:
            advisory_status = "outdated_warning"
            severity = "INFO"
            risk_score = 1.0
            remediation = f"A newer release ({entry['latest_version']}) exists; review release notes before upgrading."
            note = f"Outdated version ({version} < {entry['latest_version']}); no local CVE matched."
        else:
            advisory_status = "no_advisory_matched"
            severity = "INFO"
            risk_score = 0.0
            remediation = "No action flagged against current local advisory snapshot."
            note = "No matching advisory in local snapshot."

        status_counts[advisory_status] += 1

        enriched = dict(entry)
        enriched.update({
            "advisory_status": advisory_status,
            "severity": severity,
            "risk_score": risk_score,
            "advisory_note": note,
            "remediation_hint": remediation,
            "matched_cves": [a.get("cve_id") for a in matched_advisories if a.get("cve_id")],
        })
        evaluated_items.append(enriched)

    rank = {"known_vulnerable": 0, "outdated_warning": 1, "no_advisory_matched": 2}
    evaluated_items.sort(key=lambda item: (rank.get(item["advisory_status"], 9), -item["risk_score"], item["name"].lower()))

    return {
        "intelligence_source": feed["source"],
        "intelligence_last_updated": feed["last_updated"],
        "intelligence_disclaimer": feed["disclaimer"],
        "total_items": len(evaluated_items),
        "status_counts": status_counts,
        "items": evaluated_items,
        "findings": findings,
    }
