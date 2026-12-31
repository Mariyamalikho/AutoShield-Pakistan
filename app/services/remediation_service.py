"""
5-Point Remediation & Verification Command Advisor Service.

Generates beginner-friendly, actionable security guidance for every finding
using the five core educational questions:
  1. What was detected?
  2. Why does it matter?
  3. What could happen if ignored?
  4. How can it be fixed?
  5. How can the user verify the fix?

All suggested commands are strictly for manual user review and verification;
AutoShield never automatically executes destructive remediation actions.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from typing import Any

from app.extensions import db
from app.models.finding import Finding
from app.models.remediation import Remediation
from app.utils.platform_helpers import get_os_type

_PORT_RE = re.compile(r":(\d{1,5})\b")
_WINDOWS_INVALID_CHAR_RE = re.compile(r"[^A-Za-z0-9_.\-\\/: ]")


def _extract_remediation_hint(finding: Finding) -> str:
    """Safely extract any scanner-supplied remediation_hint from JSON evidence."""
    if not finding.evidence:
        return ""
    try:
        ev = json.loads(finding.evidence)
        if isinstance(ev, dict):
            return str(ev.get("remediation_hint") or "").strip()
    except (json.JSONDecodeError, TypeError):
        pass
    return ""


def _extract_evidence_details(finding: Finding) -> dict[str, Any]:
    """Return structured evidence details dictionary from a Finding row."""
    if not finding.evidence:
        return {}
    try:
        ev = json.loads(finding.evidence)
        if isinstance(ev, dict):
            details = ev.get("details")
            return details if isinstance(details, dict) else ev
    except (json.JSONDecodeError, TypeError):
        pass
    return {}


def _safe_token(value: str, fallback: str = "target") -> str:
    """Sanitize display values embedded inside example verification commands."""
    cleaned = _WINDOWS_INVALID_CHAR_RE.sub("", value or "").strip()
    return cleaned[:80] or fallback


def get_platform_verification_commands(finding: Finding) -> dict[str, str]:
    """
    Build read-only copyable verification commands for Windows (PowerShell)
    and Linux (bash/systemd/ufw/ss) tailored to *finding*.
    """
    cat = (finding.category or "").lower()
    comp = finding.affected_component or ""
    title_low = (finding.title or "").lower()
    details = _extract_evidence_details(finding)

    if cat == "network":
        port = details.get("port")
        if not port:
            m = _PORT_RE.search(comp) or _PORT_RE.search(finding.title or "")
            port = m.group(1) if m else "23"
        port_str = _safe_token(str(port), "23")
        return {
            "windows": f"Get-NetTCPConnection -LocalPort {port_str} -State Listen -ErrorAction SilentlyContinue | Format-Table LocalAddress,LocalPort,OwningProcess",
            "linux": f"ss -tlnp | grep ':{port_str}\\b' || echo 'Port {port_str} is no longer listening'",
        }

    if cat == "system":
        if "firewall" in title_low or "ufw" in title_low:
            return {
                "windows": "Get-NetFirewallProfile | Select-Object Name, Enabled",
                "linux": "sudo ufw status verbose || sudo systemctl status firewalld --no-pager",
            }
        if comp.startswith("service:") or "defender" in title_low or "service" in title_low:
            svc_name = _safe_token(comp.split(":", 1)[1] if ":" in comp else "WinDefend", "WinDefend")
            return {
                "windows": f"Get-Service -Name '{svc_name}' | Select-Object Name, Status, StartType",
                "linux": f"systemctl is-active {svc_name} && systemctl status {svc_name} --no-pager",
            }
        m = _PORT_RE.search(comp)
        if m:
            port_str = m.group(1)
            return {
                "windows": f"Get-NetTCPConnection -LocalPort {port_str} -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess",
                "linux": f"ss -tulnp | grep ':{port_str}\\b'",
            }
        return {
            "windows": "Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 15 Id,ProcessName,Path",
            "linux": "ps -eo pid,user,comm,%mem --sort=-%mem | head -n 15",
        }

    if cat == "password":
        if "lockout" in title_low or "length" in title_low or "complexity" in title_low or "history" in title_low:
            return {
                "windows": "net accounts",
                "linux": "grep -E '^(minlen|dcredit|ucredit|lcredit|ocredit|PASS_MIN_LEN|PASS_MAX_DAYS)' /etc/security/pwquality.conf /etc/login.defs 2>/dev/null",
            }
        return {
            "windows": "net accounts",
            "linux": "sudo pam_tally2 --help >/dev/null 2>&1 || grep -E 'pwquality|faillock' /etc/pam.d/common-* /etc/pam.d/system-auth 2>/dev/null",
        }

    if cat == "browser":
        ext_id = _safe_token(str(details.get("extension_id") or comp.split("/")[-1]), "extension_id")
        return {
            "windows": f"Get-ChildItem \"$env:LOCALAPPDATA\\Google\\Chrome\\User Data\\*\\Extensions\\{ext_id}\" -ErrorAction SilentlyContinue",
            "linux": f"ls -la ~/.config/google-chrome/*/Extensions/{ext_id} 2>/dev/null || echo 'Extension directory removed'",
        }

    if cat == "software":
        if comp.startswith("pypi:") or details.get("ecosystem") == "pypi":
            pkg = _safe_token(comp.split(":", 1)[1].split("==")[0] if ":" in comp else "requests", "requests")
            return {
                "windows": f"python -m pip show {pkg}",
                "linux": f"python3 -m pip show {pkg}",
            }
        app_hint = _safe_token(comp.split(":", 1)[-1].split("==")[0], "7-Zip")
        return {
            "windows": f"Get-ItemProperty HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\* | Where-Object {{$_.DisplayName -like '*{app_hint}*'}} | Select-Object DisplayName, DisplayVersion",
            "linux": f"dpkg -l '*{app_hint.lower()}*' 2>/dev/null || rpm -qa '*{app_hint.lower()}*'",
        }

    if cat == "malware":
        file_path = _safe_token(str(details.get("file_path") or comp.split(" (SHA-256")[0]), "target_file")
        return {
            "windows": f"Get-FileHash -Path '{file_path}' -Algorithm SHA256",
            "linux": f"sha256sum '{file_path}'",
        }

    return {
        "windows": "systeminfo | findstr /B /C:\"OS Name\" /C:\"OS Version\"",
        "linux": "uname -a",
    }


def build_five_point_guide(finding: Finding, platform_override: str | None = None) -> dict[str, Any]:
    """
    Construct the structured 5-point remediation dictionary for *finding*.
    """
    cat = (finding.category or "system").lower()
    hint = _extract_remediation_hint(finding)
    cmds = get_platform_verification_commands(finding)
    active_platform = platform_override or get_os_type()
    if active_platform not in ("windows", "linux"):
        active_platform = "cross-platform"

    category_templates: dict[str, dict[str, str]] = {
        "network": {
            "why": (
                "Exposed network ports increase the external attack surface. Legacy cleartext protocols "
                "or unauthenticated administrative services allow eavesdropping and unauthorized lateral movement."
            ),
            "impact": (
                "If ignored, attackers on the reachable network segment can intercept credentials, exploit "
                "service vulnerabilities, or gain unauthorized remote command execution."
            ),
            "fix_fallback": (
                "Review whether the service is operationally required. Disable unnecessary daemons, bind internal "
                "services strictly to 127.0.0.1, or enforce host firewall rules permitting only trusted subnets."
            ),
        },
        "system": {
            "why": (
                "Host firewall controls, core security services, and interface bindings form the primary defense layer "
                "protecting the workstation or lab server against local and network threats."
            ),
            "impact": (
                "Weak host configuration leaves listening services exposed to neighboring devices and removes "
                "early detection or containment protections during an incident."
            ),
            "fix_fallback": (
                "Re-enable host firewall profiles, restore endpoint security services, and restrict wildcard (0.0.0.0) "
                "listeners to loopback after reviewing impact with the system administrator."
            ),
        },
        "password": {
            "why": (
                "Weak minimum length, missing complexity requirements, or disabled account lockout controls make "
                "local accounts vulnerable to automated password spraying and brute-force attacks."
            ),
            "impact": (
                "An attacker attempting repeated logins without lockout throttling can compromise weak accounts "
                "and gain authenticated access to organizational systems."
            ),
            "fix_fallback": (
                "Enforce a minimum length of 12–14 characters, configure an invalid logon lockout threshold (5–10 attempts), "
                "enable MFA where available, and rotate default vendor passwords."
            ),
        },
        "browser": {
            "why": (
                "Browser extensions requesting broad host permissions (<all_urls>) or sensitive APIs (clipboardRead, "
                "webRequestBlocking) can inspect or alter sensitive web sessions if compromised or abandoned."
            ),
            "impact": (
                "Over-privileged or hijacked extensions can exfiltrate web portal data, session tokens, or clipboard contents."
            ),
            "fix_fallback": (
                "Review the extension publisher and necessity. Restrict site access in browser settings from 'On all sites' "
                "to 'On click', or uninstall extensions that are no longer actively required."
            ),
        },
        "software": {
            "why": (
                "Software packages with published security advisories or unmaintained dependencies contain known flaws "
                "that automated exploit toolkits frequently target."
            ),
            "impact": (
                "Unpatched vulnerabilities can lead to data exposure, denial of service, or arbitrary code execution "
                "when processing untrusted files or network inputs."
            ),
            "fix_fallback": (
                "Review vendor release notes, test compatibility, and update the affected application or Python library "
                "to at least the documented fixed version."
            ),
        },
        "malware": {
            "why": (
                "Static YARA rules or double-extension heuristics flag suspicious patterns commonly associated with "
                "obfuscated scripts, living-off-the-land downloaders, or masqueraded executables."
            ),
            "impact": (
                "Executing unverified suspicious artifacts could result in ransomware encryption, credential theft, "
                "or persistent unauthorized access."
            ),
            "fix_fallback": (
                "Do not execute the flagged file. Quarantine it for review, verify its SHA-256 hash against trusted "
                "software inventories, and consult IT security staff before deletion or restoration."
            ),
        },
    }

    tmpl = category_templates.get(cat, category_templates["system"])
    what_detected = (
        f"[{finding.severity}] {finding.title} on '{finding.affected_component}'. "
        f"{finding.description}"
    )
    fix_instructions = hint if hint else tmpl["fix_fallback"]
    if "review" not in fix_instructions.lower():
        fix_instructions += " (Review commands and configuration impact carefully before applying.)"

    verification_primary = cmds["windows"] if active_platform == "windows" else cmds["linux"]

    return {
        "what_detected": what_detected,
        "why_matters": tmpl["why"],
        "potential_impact": tmpl["impact"],
        "fix_instructions": fix_instructions,
        "verification_command": verification_primary,
        "windows_command": cmds["windows"],
        "linux_command": cmds["linux"],
        "platform": active_platform,
    }


def ensure_remediation_for_finding(
    finding: Finding,
    platform_override: str | None = None,
    commit: bool = True,
) -> Remediation:
    """Fetch existing Remediation row for *finding* or create one from the 5-point advisor."""
    existing = finding.remediations.first()
    if existing is not None:
        return existing

    guide = build_five_point_guide(finding, platform_override=platform_override)
    rem = Remediation(
        finding_id=finding.id,
        what_detected=guide["what_detected"],
        why_matters=guide["why_matters"],
        potential_impact=guide["potential_impact"],
        fix_instructions=guide["fix_instructions"],
        verification_command=guide["verification_command"],
        platform=guide["platform"],
        is_completed=(finding.status == "remediated"),
        verified_at=datetime.now(timezone.utc) if finding.status == "remediated" else None,
    )
    db.session.add(rem)
    if commit:
        db.session.commit()
    return rem


def backfill_missing_remediations() -> int:
    """Ensure every Finding without a Remediation row gets a structured 5-point guide."""
    findings = Finding.query.all()
    created = 0
    for f in findings:
        if f.remediations.count() == 0:
            ensure_remediation_for_finding(f, commit=False)
            created += 1
    if created > 0:
        db.session.commit()
    return created
