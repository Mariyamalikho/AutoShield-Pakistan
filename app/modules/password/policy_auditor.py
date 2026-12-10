"""
Local OS password policy and lockout threshold auditor.

Inspects password aging, minimum length, complexity enforcement, and
account lockout policies in read-only mode without ever accessing user
password hashes, SAM databases, or /etc/shadow.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Any

from app.utils.platform_helpers import get_os_type, is_admin


def _run_readonly(cmd: list[str], timeout: int = 6) -> tuple[int, str, str]:
    """Execute a safe read-only OS policy query command."""
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return proc.returncode, proc.stdout or "", proc.stderr or ""
    except (FileNotFoundError, PermissionError, subprocess.TimeoutExpired, OSError) as exc:
        return 1, "", str(exc)


def _parse_int_or_none(raw: str) -> int | None:
    """Convert numeric string to int, returning None for 'Never'/'None'/'Unlimited'."""
    cleaned = raw.strip().lower()
    if cleaned in ("never", "none", "unlimited", "not specified", ""):
        return None
    digits = re.search(r"\d+", cleaned)
    return int(digits.group(0)) if digits else None


def parse_net_accounts_output(output: str) -> dict[str, Any]:
    """
    Parse Windows ``net accounts`` output into structured policy attributes.
    """
    policy: dict[str, Any] = {
        "min_password_length": None,
        "min_password_age_days": None,
        "max_password_age_days": None,
        "password_history_length": None,
        "lockout_threshold": None,
        "lockout_duration_mins": None,
        "lockout_window_mins": None,
        "complexity_enabled": None,
    }

    for raw_line in output.splitlines():
        if ":" not in raw_line:
            continue
        key_part, val_part = raw_line.split(":", 1)
        key = key_part.strip().lower()
        val = val_part.strip()

        if "minimum password age" in key:
            policy["min_password_age_days"] = _parse_int_or_none(val)
        elif "maximum password age" in key:
            policy["max_password_age_days"] = _parse_int_or_none(val)
        elif "minimum password length" in key:
            policy["min_password_length"] = _parse_int_or_none(val)
        elif "length of password history" in key:
            policy["password_history_length"] = _parse_int_or_none(val)
        elif "lockout threshold" in key:
            policy["lockout_threshold"] = _parse_int_or_none(val)
        elif "lockout duration" in key:
            policy["lockout_duration_mins"] = _parse_int_or_none(val)
        elif "lockout observation window" in key:
            policy["lockout_window_mins"] = _parse_int_or_none(val)

    return policy


def parse_secedit_inf(content: str) -> dict[str, Any]:
    """Parse PasswordComplexity and related flags from an exported secedit INF."""
    parsed: dict[str, Any] = {}
    for line in content.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("[") or "=" not in clean:
            continue
        k, v = clean.split("=", 1)
        key = k.strip()
        val = v.strip()
        if key == "PasswordComplexity":
            parsed["complexity_enabled"] = (val == "1")
        elif key == "MinimumPasswordLength":
            parsed["min_password_length"] = _parse_int_or_none(val)
        elif key == "LockoutBadCount":
            parsed["lockout_threshold"] = _parse_int_or_none(val)
    return parsed


def _inspect_windows_policy() -> dict[str, Any]:
    """Collect Windows local password and lockout policy via net accounts / secedit."""
    if not shutil.which("net"):
        return {
            "platform": "windows",
            "supported": False,
            "source": "Windows Security Policy",
            "policy": {},
            "requires_admin": False,
            "warning": "'net' command is unavailable on PATH.",
            "findings": [],
        }

    rc, stdout, stderr = _run_readonly(["net", "accounts"])
    if rc != 0 or not stdout.strip():
        return {
            "platform": "windows",
            "supported": True,
            "source": "net accounts",
            "policy": {},
            "requires_admin": True,
            "warning": stderr.strip() or "Unable to query Windows account policy via net accounts.",
            "findings": [],
        }

    policy = parse_net_accounts_output(stdout)
    requires_admin = False
    warning: str | None = None

    # Attempt secedit complexity check only when elevated; always delete temp export
    if is_admin() and shutil.which("secedit"):
        fd, tmp_path = tempfile.mkstemp(prefix="autoshield_secpol_", suffix=".inf")
        os.close(fd)
        try:
            sec_rc, _, _ = _run_readonly(
                ["secedit", "/export", "/cfg", tmp_path, "/areas", "SECURITYPOLICY"]
            )
            if sec_rc == 0 and Path(tmp_path).exists():
                inf_text = Path(tmp_path).read_text(encoding="utf-16", errors="ignore")
                if "PasswordComplexity" not in inf_text:
                    inf_text = Path(tmp_path).read_text(encoding="utf-8", errors="ignore")
                sec_data = parse_secedit_inf(inf_text)
                if "complexity_enabled" in sec_data:
                    policy["complexity_enabled"] = sec_data["complexity_enabled"]
        finally:
            try:
                Path(tmp_path).unlink(missing_ok=True)
            except OSError:
                pass
    else:
        requires_admin = True
        warning = (
            "Password complexity enforcement (secedit SECURITYPOLICY) requires Administrator privileges; "
            "length, aging, and lockout limits were retrieved via 'net accounts'."
        )

    findings = _evaluate_policy_compliance(policy)
    return {
        "platform": "windows",
        "supported": True,
        "source": "net accounts" + (" + secedit" if policy.get("complexity_enabled") is not None else ""),
        "policy": policy,
        "requires_admin": requires_admin,
        "warning": warning,
        "findings": findings,
    }


def parse_pwquality_conf(content: str) -> dict[str, Any]:
    """Parse Linux /etc/security/pwquality.conf key=value parameters."""
    parsed: dict[str, Any] = {}
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or "=" not in line:
            continue
        k, v = line.split("=", 1)
        key = k.strip().lower()
        val = v.strip()
        try:
            parsed[key] = int(val)
        except ValueError:
            parsed[key] = val
    return parsed


def parse_login_defs(content: str) -> dict[str, int | None]:
    """Parse aging and length defaults from Linux /etc/login.defs."""
    parsed: dict[str, int | None] = {}
    keys = {"PASS_MAX_DAYS", "PASS_MIN_DAYS", "PASS_MIN_LEN", "PASS_WARN_AGE"}
    for raw_line in content.splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) >= 2 and parts[0] in keys:
            parsed[parts[0]] = _parse_int_or_none(parts[1])
    return parsed


def _inspect_linux_policy(
    pwquality_path: Path = Path("/etc/security/pwquality.conf"),
    login_defs_path: Path = Path("/etc/login.defs"),
    pam_paths: tuple[Path, ...] = (
        Path("/etc/pam.d/common-password"),
        Path("/etc/pam.d/system-auth"),
        Path("/etc/pam.d/common-auth"),
    ),
) -> dict[str, Any]:
    """Read Linux PAM, pwquality, and login.defs password policy settings."""
    policy: dict[str, Any] = {
        "min_password_length": None,
        "min_password_age_days": None,
        "max_password_age_days": None,
        "password_history_length": None,
        "lockout_threshold": None,
        "lockout_duration_mins": None,
        "complexity_enabled": None,
    }
    requires_admin = False
    sources: list[str] = []

    if pwquality_path.exists():
        try:
            pwq = parse_pwquality_conf(pwquality_path.read_text(encoding="utf-8", errors="ignore"))
            sources.append(str(pwquality_path))
            if "minlen" in pwq and isinstance(pwq["minlen"], int):
                policy["min_password_length"] = pwq["minlen"]
            credit_keys = ("dcredit", "ucredit", "lcredit", "ocredit")
            if any(k in pwq for k in credit_keys):
                policy["complexity_enabled"] = any(
                    isinstance(pwq.get(k), int) and pwq[k] < 0 for k in credit_keys
                )
        except PermissionError:
            requires_admin = True

    if login_defs_path.exists():
        try:
            ld = parse_login_defs(login_defs_path.read_text(encoding="utf-8", errors="ignore"))
            sources.append(str(login_defs_path))
            if policy["min_password_length"] is None and ld.get("PASS_MIN_LEN") is not None:
                policy["min_password_length"] = ld["PASS_MIN_LEN"]
            policy["min_password_age_days"] = ld.get("PASS_MIN_DAYS")
            policy["max_password_age_days"] = ld.get("PASS_MAX_DAYS")
        except PermissionError:
            requires_admin = True

    for pam_file in pam_paths:
        if not pam_file.exists():
            continue
        try:
            pam_text = pam_file.read_text(encoding="utf-8", errors="ignore")
            sources.append(str(pam_file))
            if "pam_pwquality" in pam_text and policy["complexity_enabled"] is None:
                policy["complexity_enabled"] = True
            faillock_match = re.search(r"pam_(?:faillock|tally2).*?\bdeny=(\d+)", pam_text)
            if faillock_match:
                policy["lockout_threshold"] = int(faillock_match.group(1))
            remember_match = re.search(r"\bremember=(\d+)", pam_text)
            if remember_match:
                policy["password_history_length"] = int(remember_match.group(1))
        except PermissionError:
            requires_admin = True

    findings = _evaluate_policy_compliance(policy) if sources else []
    warning = None if sources else "No readable Linux password policy files found."
    return {
        "platform": "linux",
        "supported": bool(sources),
        "source": ", ".join(sources) if sources else "Unavailable",
        "policy": policy,
        "requires_admin": requires_admin,
        "warning": warning,
        "findings": findings,
    }


def _evaluate_policy_compliance(policy: dict[str, Any]) -> list[dict[str, Any]]:
    """Compare retrieved OS policy values against baseline cyber-hygiene thresholds."""
    findings: list[dict[str, Any]] = []

    min_len = policy.get("min_password_length")
    if min_len is not None:
        if min_len < 8:
            findings.append({
                "title": f"Minimum password length is only {min_len} characters",
                "severity": "HIGH",
                "risk_score": 8.0,
                "description": (
                    f"OS policy permits passwords shorter than 8 characters (configured: {min_len}). "
                    "Short passwords fall quickly to automated guessing."
                ),
                "affected_component": "OS Password Policy (Minimum Length)",
                "remediation": "Set minimum password length to at least 12 characters (or 14+ per modern baseline).",
                "evidence": {"min_password_length": min_len, "recommended_min": 12},
            })
        elif min_len < 12:
            findings.append({
                "title": f"Minimum password length ({min_len}) is below 12-character baseline",
                "severity": "MEDIUM",
                "risk_score": 5.0,
                "description": (
                    f"Configured minimum length is {min_len} characters. "
                    "Baseline hygiene benchmarks recommend 12–14 characters."
                ),
                "affected_component": "OS Password Policy (Minimum Length)",
                "remediation": "Increase minimum password length policy to at least 12 characters.",
                "evidence": {"min_password_length": min_len, "recommended_min": 12},
            })

    lockout = policy.get("lockout_threshold")
    if lockout is None or lockout == 0:
        findings.append({
            "title": "Account lockout threshold is disabled",
            "severity": "HIGH",
            "risk_score": 7.5,
            "description": (
                "No failed-login lockout threshold is enforced, increasing exposure to "
                "automated password guessing and brute-force attempts."
            ),
            "affected_component": "OS Account Lockout Policy",
            "remediation": "Configure account lockout threshold to 5–10 invalid attempts with a 15-minute reset window.",
            "evidence": {"lockout_threshold": lockout},
        })
    elif lockout > 10:
        findings.append({
            "title": f"Permissive account lockout threshold ({lockout} attempts)",
            "severity": "LOW",
            "risk_score": 3.5,
            "description": f"Lockout triggers after {lockout} failed logins, exceeding the 5–10 attempt guideline.",
            "affected_component": "OS Account Lockout Policy",
            "remediation": "Lower the invalid logon threshold to 5–10 attempts.",
            "evidence": {"lockout_threshold": lockout},
        })

    if policy.get("complexity_enabled") is False:
        findings.append({
            "title": "OS password complexity requirement is disabled",
            "severity": "MEDIUM",
            "risk_score": 6.0,
            "description": "Password complexity enforcement is turned off in local security policy.",
            "affected_component": "OS Password Complexity Policy",
            "remediation": "Enable complexity enforcement or enforce long multi-word passphrases (>= 14 chars).",
            "evidence": {"complexity_enabled": False},
        })

    history = policy.get("password_history_length")
    if history is not None and history < 5:
        findings.append({
            "title": f"Short password history retention ({history} passwords)",
            "severity": "LOW",
            "risk_score": 3.0,
            "description": f"Only {history} previous passwords are remembered, permitting rapid password cycling.",
            "affected_component": "OS Password History Policy",
            "remediation": "Configure password history to remember at least 5–24 previous passwords.",
            "evidence": {"password_history_length": history},
        })

    return findings


def inspect_local_password_policy() -> dict[str, Any]:
    """Inspect local OS password and lockout policy in read-only mode."""
    os_type = get_os_type()
    if os_type == "windows":
        return _inspect_windows_policy()
    if os_type == "linux":
        return _inspect_linux_policy()
    return {
        "platform": os_type,
        "supported": False,
        "source": "Unsupported OS",
        "policy": {},
        "requires_admin": False,
        "warning": f"Automated OS password policy inspection is not implemented for '{os_type}'.",
        "findings": [],
    }
