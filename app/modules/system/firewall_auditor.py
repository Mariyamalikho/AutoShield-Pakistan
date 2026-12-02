"""
Read-only host firewall inspection across Windows and Linux platforms.

Queries native firewall utilities (netsh on Windows; ufw, firewalld, or
iptables on Linux) without modifying any rules or profiles. Gracefully
degrades and emits privilege warnings when elevated permissions are needed.
"""
from __future__ import annotations

import re
import shutil
import subprocess
from typing import Any

from app.utils.platform_helpers import get_os_type

_PROFILE_PATTERN = re.compile(r"^(Domain|Private|Public)\s+Profile\s+Settings", re.IGNORECASE)
_STATE_PATTERN = re.compile(r"^State\s+(ON|OFF)\b", re.IGNORECASE)


def _run_readonly(cmd: list[str], timeout: int = 5) -> tuple[int, str, str]:
    """Execute a read-only inspection command safely with bounded timeout."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except FileNotFoundError:
        return 127, "", "Command not found"
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"
    except PermissionError:
        return 126, "", "Permission denied"
    except OSError as exc:
        return 1, "", str(exc)


def parse_windows_netsh_output(output: str) -> dict[str, str]:
    """
    Parse ``netsh advfirewall show allprofiles`` output into profile states.

    Returns a mapping such as ``{"Domain": "ON", "Private": "ON", "Public": "OFF"}``.
    """
    profiles: dict[str, str] = {}
    current_profile: str | None = None

    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        profile_match = _PROFILE_PATTERN.match(line)
        if profile_match:
            current_profile = profile_match.group(1).capitalize()
            continue

        if current_profile:
            state_match = _STATE_PATTERN.match(line)
            if state_match:
                profiles[current_profile] = state_match.group(1).upper()
                current_profile = None

    return profiles


def _inspect_windows_firewall() -> dict[str, Any]:
    """Inspect Windows Defender Firewall profile states via netsh."""
    if not shutil.which("netsh"):
        return {
            "platform": "windows",
            "supported": False,
            "backend": "Windows Defender Firewall (netsh)",
            "overall_status": "unknown",
            "profiles": {},
            "requires_admin": False,
            "warning": "netsh utility not found on PATH.",
            "findings": [],
        }

    rc, stdout, stderr = _run_readonly(["netsh", "advfirewall", "show", "allprofiles"])
    combined = f"{stdout}\n{stderr}".lower()

    if rc != 0 and ("elevation" in combined or "administrator" in combined or "access is denied" in combined):
        return {
            "platform": "windows",
            "supported": True,
            "backend": "Windows Defender Firewall (netsh)",
            "overall_status": "permission_denied",
            "profiles": {},
            "requires_admin": True,
            "warning": "Administrator privileges are required to query Windows Firewall profile states.",
            "findings": [],
        }

    profiles = parse_windows_netsh_output(stdout)
    if not profiles:
        return {
            "platform": "windows",
            "supported": True,
            "backend": "Windows Defender Firewall (netsh)",
            "overall_status": "unknown",
            "profiles": {},
            "requires_admin": rc != 0,
            "warning": stderr.strip() or "Unable to parse firewall profile status.",
            "findings": [],
        }

    disabled = [name for name, state in profiles.items() if state != "ON"]
    findings: list[dict[str, Any]] = []

    if len(disabled) == len(profiles):
        overall = "disabled"
        findings.append({
            "title": "Windows Defender Firewall is disabled on all profiles",
            "severity": "HIGH",
            "risk_score": 8.0,
            "description": (
                "Domain, Private, and Public firewall profiles are all turned OFF, "
                "leaving listening services exposed to inbound network traffic."
            ),
            "affected_component": "Windows Defender Firewall",
            "remediation": (
                "Enable Windows Defender Firewall across all profiles via Windows Security "
                "or run 'Set-NetFirewallProfile -Profile Domain,Private,Public -Enabled True' as Administrator."
            ),
            "evidence": profiles,
        })
    elif disabled:
        overall = "partial"
        for prof in disabled:
            findings.append({
                "title": f"Windows Firewall {prof} profile is OFF",
                "severity": "MEDIUM" if prof != "Public" else "HIGH",
                "risk_score": 7.0 if prof == "Public" else 5.5,
                "description": (
                    f"The '{prof}' firewall profile is currently disabled, allowing unsolicited "
                    "inbound connections when connected to matching networks."
                ),
                "affected_component": f"Windows Firewall ({prof})",
                "remediation": f"Enable the {prof} firewall profile in Windows Security settings.",
                "evidence": profiles,
            })
    else:
        overall = "enabled"

    return {
        "platform": "windows",
        "supported": True,
        "backend": "Windows Defender Firewall (netsh)",
        "overall_status": overall,
        "profiles": profiles,
        "requires_admin": False,
        "warning": None,
        "findings": findings,
    }


def _inspect_linux_firewall() -> dict[str, Any]:
    """Inspect UFW, firewalld, or iptables state on Linux hosts."""
    findings: list[dict[str, Any]] = []

    # 1. Try UFW
    if shutil.which("ufw"):
        rc, stdout, stderr = _run_readonly(["ufw", "status"])
        text = f"{stdout}\n{stderr}".lower()
        if "need to be root" in text or "permission denied" in text or rc in (1, 126):
            if "status:" not in text:
                return {
                    "platform": "linux",
                    "supported": True,
                    "backend": "UFW",
                    "overall_status": "permission_denied",
                    "profiles": {},
                    "requires_admin": True,
                    "warning": "Root/sudo privileges are required to inspect UFW status.",
                    "findings": [],
                }
        if "status: active" in text:
            return {
                "platform": "linux",
                "supported": True,
                "backend": "UFW",
                "overall_status": "enabled",
                "profiles": {"UFW": "ON"},
                "requires_admin": False,
                "warning": None,
                "findings": [],
            }
        if "status: inactive" in text:
            findings.append({
                "title": "UFW host firewall is inactive",
                "severity": "HIGH",
                "risk_score": 7.8,
                "description": "Uncomplicated Firewall (UFW) is installed but currently inactive.",
                "affected_component": "UFW Firewall",
                "remediation": "Allow required administrative ports (e.g. 'sudo ufw allow ssh') and run 'sudo ufw enable'.",
                "evidence": {"ufw": "inactive"},
            })
            return {
                "platform": "linux",
                "supported": True,
                "backend": "UFW",
                "overall_status": "disabled",
                "profiles": {"UFW": "OFF"},
                "requires_admin": False,
                "warning": None,
                "findings": findings,
            }

    # 2. Try firewalld
    if shutil.which("firewall-cmd"):
        rc, stdout, stderr = _run_readonly(["firewall-cmd", "--state"])
        state_text = stdout.strip().lower()
        if state_text == "running":
            return {
                "platform": "linux",
                "supported": True,
                "backend": "firewalld",
                "overall_status": "enabled",
                "profiles": {"firewalld": "ON"},
                "requires_admin": False,
                "warning": None,
                "findings": [],
            }
        if "authorization" in stderr.lower() or "permission" in stderr.lower():
            return {
                "platform": "linux",
                "supported": True,
                "backend": "firewalld",
                "overall_status": "permission_denied",
                "profiles": {},
                "requires_admin": True,
                "warning": "Root/sudo privileges are required to inspect firewalld.",
                "findings": [],
            }

    # 3. Fallback to iptables check
    if shutil.which("iptables"):
        rc, stdout, stderr = _run_readonly(["iptables", "-L", "-n"])
        if rc != 0 and ("permission denied" in stderr.lower() or "must be root" in stderr.lower()):
            return {
                "platform": "linux",
                "supported": True,
                "backend": "iptables",
                "overall_status": "permission_denied",
                "profiles": {},
                "requires_admin": True,
                "warning": "Root/sudo privileges are required to read iptables rules.",
                "findings": [],
            }
        if rc == 0:
            has_rules = len([ln for ln in stdout.splitlines() if ln.strip()]) > 8
            return {
                "platform": "linux",
                "supported": True,
                "backend": "iptables",
                "overall_status": "enabled" if has_rules else "disabled",
                "profiles": {"iptables": "ON" if has_rules else "OFF"},
                "requires_admin": False,
                "warning": None if has_rules else "No active iptables filtering rules detected.",
                "findings": findings,
            }

    return {
        "platform": "linux",
        "supported": False,
        "backend": "None detected",
        "overall_status": "unknown",
        "profiles": {},
        "requires_admin": False,
        "warning": "No supported Linux firewall CLI (ufw, firewall-cmd, iptables) detected.",
        "findings": [],
    }


def inspect_firewall() -> dict[str, Any]:
    """
    Inspect the host's native firewall configuration in read-only mode.

    Supports Windows (netsh) and Linux (ufw/firewalld/iptables).
    """
    os_type = get_os_type()
    if os_type == "windows":
        return _inspect_windows_firewall()
    if os_type == "linux":
        return _inspect_linux_firewall()
    return {
        "platform": os_type,
        "supported": False,
        "backend": "Unsupported OS",
        "overall_status": "unknown",
        "profiles": {},
        "requires_admin": False,
        "warning": f"Automated firewall inspection is not implemented for '{os_type}'.",
        "findings": [],
    }
