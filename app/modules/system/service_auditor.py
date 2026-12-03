"""
Read-only security-relevant host service and configuration posture inspector.

Inspects security-relevant OS services (such as Windows Defender, Firewall,
Remote Registry, Telnet, or Linux SSH/UFW/Fail2Ban) without modifying or
terminating any service.
"""
from __future__ import annotations

import shutil
import subprocess
from typing import Any

import psutil

from app.utils.platform_helpers import get_os_type

# Windows services inspected for security posture
_WINDOWS_WATCHED_SERVICES: dict[str, dict[str, Any]] = {
    "WinDefend": {
        "label": "Microsoft Defender Antivirus",
        "expected": "running",
        "severity_if_unexpected": "HIGH",
        "risk_score": 7.5,
        "description": "Microsoft Defender Antivirus service is not running.",
        "remediation": "Verify endpoint antivirus protection is active and up to date in Windows Security.",
    },
    "mpssvc": {
        "label": "Windows Defender Firewall Service",
        "expected": "running",
        "severity_if_unexpected": "HIGH",
        "risk_score": 7.8,
        "description": "The core Windows Defender Firewall service is not active.",
        "remediation": "Enable the Windows Defender Firewall service (mpssvc) via Services or Windows Security.",
    },
    "RemoteRegistry": {
        "label": "Remote Registry Service",
        "expected": "stopped",
        "severity_if_unexpected": "MEDIUM",
        "risk_score": 5.5,
        "description": "Remote Registry allows authorized remote hosts to modify local Windows registry settings.",
        "remediation": "Set Remote Registry startup type to Disabled unless explicitly needed by IT management tools.",
    },
    "TlntSvr": {
        "label": "Telnet Server",
        "expected": "stopped",
        "severity_if_unexpected": "CRITICAL",
        "risk_score": 9.5,
        "description": "Windows Telnet Server transmits authentication and session commands in plaintext.",
        "remediation": "Stop and disable the TlntSvr service immediately and migrate to OpenSSH.",
    },
}

# Linux systemd units inspected when systemctl is available
_LINUX_WATCHED_SERVICES: dict[str, dict[str, Any]] = {
    "ssh": {
        "label": "OpenSSH Server",
        "expected": "informational",
    },
    "fail2ban": {
        "label": "Fail2Ban Intrusion Prevention",
        "expected": "informational",
    },
    "unattended-upgrades": {
        "label": "Unattended Security Upgrades",
        "expected": "informational",
    },
}


def _inspect_windows_services() -> dict[str, Any]:
    """Query status of security-relevant Windows services via psutil."""
    services: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    requires_admin = False

    if not hasattr(psutil, "win_service_get"):
        return {
            "platform": "windows",
            "services": [],
            "requires_admin": False,
            "findings": [],
        }

    for svc_name, meta in _WINDOWS_WATCHED_SERVICES.items():
        try:
            svc = psutil.win_service_get(svc_name)
            info = svc.as_dict()
            status = str(info.get("status", "unknown")).lower()
            start_type = str(info.get("start_type", "unknown")).lower()
            installed = True
        except psutil.NoSuchProcess:
            status = "not_installed"
            start_type = "—"
            installed = False
        except psutil.AccessDenied:
            status = "access_denied"
            start_type = "unknown"
            installed = True
            requires_admin = True
        except OSError:
            status = "unknown"
            start_type = "unknown"
            installed = False

        expected = meta["expected"]
        compliant = True
        if installed and status != "access_denied":
            if expected == "running" and status != "running":
                compliant = False
            elif expected == "stopped" and status == "running":
                compliant = False

        services.append({
            "name": svc_name,
            "label": meta["label"],
            "status": status,
            "start_type": start_type,
            "expected": expected,
            "compliant": compliant,
        })

        if not compliant:
            findings.append({
                "title": f"{meta['label']} ({svc_name}) is {status}",
                "severity": meta["severity_if_unexpected"],
                "risk_score": meta["risk_score"],
                "description": meta["description"],
                "affected_component": f"service:{svc_name}",
                "remediation": meta["remediation"],
                "evidence": {"service": svc_name, "status": status, "start_type": start_type},
            })

    return {
        "platform": "windows",
        "services": services,
        "requires_admin": requires_admin,
        "findings": findings,
    }


def _inspect_linux_services() -> dict[str, Any]:
    """Query status of key Linux systemd services in read-only mode."""
    services: list[dict[str, Any]] = []
    if not shutil.which("systemctl"):
        return {
            "platform": "linux",
            "services": [],
            "requires_admin": False,
            "findings": [],
        }

    for unit, meta in _LINUX_WATCHED_SERVICES.items():
        try:
            res = subprocess.run(
                ["systemctl", "is-active", unit],
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            status = res.stdout.strip() or "inactive"
        except (OSError, subprocess.TimeoutExpired):
            status = "unknown"

        services.append({
            "name": unit,
            "label": meta["label"],
            "status": status,
            "start_type": "systemd",
            "expected": meta["expected"],
            "compliant": True,
        })

    return {
        "platform": "linux",
        "services": services,
        "requires_admin": False,
        "findings": [],
    }


def inspect_security_services() -> dict[str, Any]:
    """Inspect platform security services without altering configuration."""
    os_type = get_os_type()
    if os_type == "windows":
        return _inspect_windows_services()
    if os_type == "linux":
        return _inspect_linux_services()
    return {
        "platform": os_type,
        "services": [],
        "requires_admin": False,
        "findings": [],
    }
