"""
Explainable permission risk assessment for browser extensions.

Assigns transparent risk indicators based on requested API and host
permissions plus manifest version. High-privilege permissions do not imply
an extension is malicious; they indicate broader data exposure if the
extension is compromised, over-privileged, or unmaintained.
"""
from __future__ import annotations

from typing import Any

# API permission indicators with risk weights and plain-language rationale
_API_PERMISSION_RULES: dict[str, dict[str, Any]] = {
    "debugger": {
        "severity": "HIGH",
        "weight": 35,
        "reason": "Grants full DevTools instrumentation access over open browser tabs.",
    },
    "webRequestBlocking": {
        "severity": "HIGH",
        "weight": 30,
        "reason": "Can intercept, inspect, modify, or block HTTP requests in real time.",
    },
    "nativeMessaging": {
        "severity": "HIGH",
        "weight": 28,
        "reason": "Allows communication with external native executables outside the browser sandbox.",
    },
    "webRequest": {
        "severity": "MEDIUM",
        "weight": 20,
        "reason": "Can observe and analyze network request headers and URLs.",
    },
    "cookies": {
        "severity": "MEDIUM",
        "weight": 22,
        "reason": "Can read and modify session cookies across permitted origins.",
    },
    "clipboardRead": {
        "severity": "MEDIUM",
        "weight": 20,
        "reason": "Can read text or sensitive snippets copied to the system clipboard.",
    },
    "proxy": {
        "severity": "MEDIUM",
        "weight": 20,
        "reason": "Can redirect browser traffic through custom proxy configurations.",
    },
    "management": {
        "severity": "MEDIUM",
        "weight": 18,
        "reason": "Can inspect, enable, disable, or uninstall other browser extensions.",
    },
    "history": {
        "severity": "MEDIUM",
        "weight": 15,
        "reason": "Can read the user's visited URL history.",
    },
    "downloads": {
        "severity": "MEDIUM",
        "weight": 15,
        "reason": "Can initiate, inspect, and manage file downloads.",
    },
    "tabs": {
        "severity": "LOW",
        "weight": 10,
        "reason": "Can inspect URLs and titles of open browser tabs.",
    },
    "clipboardWrite": {
        "severity": "LOW",
        "weight": 8,
        "reason": "Can write data into the system clipboard.",
    },
    "geolocation": {
        "severity": "LOW",
        "weight": 8,
        "reason": "Can query the device's geographic location.",
    },
}

_BROAD_HOST_PATTERNS: frozenset[str] = frozenset({
    "<all_urls>",
    "*://*/*",
    "http://*/*",
    "https://*/*",
})


def _is_broad_host_pattern(pattern: str) -> bool:
    """Return True if a host permission grants access to all or most websites."""
    norm = pattern.strip().lower()
    if norm in _BROAD_HOST_PATTERNS:
        return True
    if norm.startswith(("*://*.", "http://*.", "https://*.")):
        return False
    return norm.endswith("://*/*") or norm == "*"


def evaluate_extension_permissions(extension: dict[str, Any]) -> dict[str, Any]:
    """
    Analyze permissions of a single parsed extension manifest.

    Returns the enriched extension dict plus severity, score (0–10),
    explainable flagged permissions, and remediation advice.
    """
    api_perms: list[str] = extension.get("permissions", [])
    host_perms: list[str] = extension.get("host_permissions", [])
    manifest_ver = extension.get("manifest_version")

    flagged: list[dict[str, str]] = []
    total_weight = 0
    highest_rank = 0  # 0=INFO, 1=LOW, 2=MEDIUM, 3=HIGH

    rank_map = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3}

    # Check host permissions
    broad_hosts = [hp for hp in host_perms if _is_broad_host_pattern(hp)]
    if broad_hosts:
        total_weight += 35
        highest_rank = max(highest_rank, rank_map["HIGH"])
        flagged.append({
            "permission": ", ".join(broad_hosts),
            "severity": "HIGH",
            "reason": "Requests access to read and modify page data across all websites.",
        })
    elif host_perms:
        total_weight += 10
        highest_rank = max(highest_rank, rank_map["LOW"])
        flagged.append({
            "permission": f"{len(host_perms)} specific host pattern(s)",
            "severity": "LOW",
            "reason": "Requests scoped script/data access to specific domains.",
        })

    # Check API permissions
    for perm in api_perms:
        rule = _API_PERMISSION_RULES.get(perm)
        if rule:
            total_weight += rule["weight"]
            highest_rank = max(highest_rank, rank_map[rule["severity"]])
            flagged.append({
                "permission": perm,
                "severity": rule["severity"],
                "reason": rule["reason"],
            })

    # Legacy Manifest V2 check
    if manifest_ver == 2:
        total_weight += 10
        highest_rank = max(highest_rank, rank_map["LOW"])
        flagged.append({
            "permission": "Manifest V2",
            "severity": "LOW",
            "reason": "Uses legacy Manifest V2 architecture being phased out across Chromium browsers.",
        })

    inv_rank = {0: "INFO", 1: "LOW", 2: "MEDIUM", 3: "HIGH"}
    severity = inv_rank[highest_rank]
    risk_score = round(min(10.0, total_weight / 10.0), 1)

    if severity == "HIGH":
        remediation = (
            "Verify the publisher is trusted and actively maintained. In browser extension settings, "
            "restrict 'Site access' from 'On all sites' to 'On click' or specific sites, or remove if unused."
        )
    elif severity == "MEDIUM":
        remediation = (
            "Confirm the extension legitimately requires these permissions (e.g., clipboard or history access). "
            "Remove unnecessary extensions to minimize browser attack surface."
        )
    else:
        remediation = "Periodically review installed extensions and remove any that are no longer needed."

    enriched = dict(extension)
    enriched.update({
        "severity": severity,
        "risk_score": risk_score,
        "flagged_permissions": flagged,
        "flagged_count": len(flagged),
        "remediation_hint": remediation,
    })
    return enriched


def analyze_browser_extensions(scan_report: dict[str, Any]) -> dict[str, Any]:
    """
    Evaluate all discovered extensions and build structured Finding records.
    """
    analyzed: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    severity_counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0, "INFO": 0}

    for ext in scan_report.get("extensions", []):
        item = evaluate_extension_permissions(ext)
        analyzed.append(item)
        sev = item["severity"]
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        if sev in ("HIGH", "MEDIUM"):
            reasons = "; ".join(f"{fp['permission']}: {fp['reason']}" for fp in item["flagged_permissions"])
            findings.append({
                "title": f"Broad extension permissions: {item['name']} ({item['browser']})",
                "severity": sev,
                "risk_score": item["risk_score"],
                "description": (
                    f"Extension '{item['name']}' (ID: {item['extension_id']}, v{item['version']}) "
                    f"requests elevated permissions. Permission indicators do not confirm malicious intent, "
                    f"but increase impact if compromised. Details: {reasons}"
                ),
                "affected_component": f"{item['browser']}/{item['profile']}/{item['extension_id']}",
                "remediation": item["remediation_hint"],
                "evidence": {
                    "extension_id": item["extension_id"],
                    "version": item["version"],
                    "manifest_version": item["manifest_version"],
                    "flagged_permissions": item["flagged_permissions"],
                },
            })

    rank_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    analyzed.sort(key=lambda e: (rank_order.get(e["severity"], 9), -e["risk_score"], e["name"].lower()))

    return {
        "browsers_scanned": scan_report.get("browsers_scanned", []),
        "profiles_scanned": scan_report.get("profiles_scanned", 0),
        "total_extensions": len(analyzed),
        "severity_counts": severity_counts,
        "extensions": analyzed,
        "errors": scan_report.get("errors", []),
        "findings": findings,
    }
