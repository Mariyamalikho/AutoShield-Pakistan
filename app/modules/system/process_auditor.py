"""
Running process inventory auditor using psutil.

Safely enumerates active processes with PID, name, executable path,
owning user, and resident memory footprint. Intentionally omits process
environment variables and command-line arguments so secrets passed via
CLI flags or environment are never persisted to SQLite.
"""
from __future__ import annotations

import datetime
from typing import Any

import psutil

# Directories where user-writable or temporary executables warrant review
_TEMP_PATH_MARKERS: tuple[str, ...] = (
    "/tmp/",
    "/var/tmp/",
    "/dev/shm/",
    "\\appdata\\local\\temp\\",
    "\\windows\\temp\\",
)

# Process names commonly associated with unencrypted legacy administration
_LEGACY_SERVICE_PROCESSES: dict[str, dict[str, str]] = {
    "telnetd": {
        "severity": "CRITICAL",
        "reason": "Legacy Telnet daemon transmits credentials and commands in plaintext.",
        "remediation": "Stop and disable the Telnet service and migrate administration to SSH.",
    },
    "tlntsvr.exe": {
        "severity": "CRITICAL",
        "reason": "Windows Telnet Server transmits session traffic in plaintext.",
        "remediation": "Disable the Telnet Server service and use OpenSSH or WinRM over HTTPS.",
    },
}


def _safe_attr(proc: psutil.Process, attr_name: str, default: Any = None) -> tuple[Any, bool]:
    """Safely query a single process attribute; returns (value, access_denied)."""
    try:
        attr = getattr(proc, attr_name)
        value = attr() if callable(attr) else attr
        return value, False
    except psutil.AccessDenied:
        return default, True
    except (psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
        return default, False


def _is_temp_executable(exe_path: str | None) -> bool:
    """Return True if an executable path resides inside a temporary directory."""
    if not exe_path:
        return False
    normalized = exe_path.replace("/", "\\").lower()
    unix_normalized = exe_path.replace("\\", "/").lower()
    return any(
        marker in normalized or marker in unix_normalized
        for marker in _TEMP_PATH_MARKERS
    )


def enumerate_processes(limit: int = 150) -> dict[str, Any]:
    """
    Enumerate running host processes sorted descending by memory usage.

    Handles ``psutil.AccessDenied`` and transient process exits cleanly.
    Never reads ``cmdline`` or ``environ`` to avoid capturing credentials.

    Parameters
    ----------
    limit:
        Maximum number of process rows returned for display/storage.

    Returns
    -------
    dict[str, Any]
        ``{processes, total_count, access_denied_count, findings, requires_admin}``
    """
    processes: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    access_denied_count = 0
    total_count = 0

    for proc in psutil.process_iter(attrs=None):
        total_count += 1
        try:
            pid = proc.pid
            name, denied_name = _safe_attr(proc, "name", "unknown")
            exe, denied_exe = _safe_attr(proc, "exe", None)
            username, denied_user = _safe_attr(proc, "username", None)
            status, _ = _safe_attr(proc, "status", "unknown")
            mem_info, denied_mem = _safe_attr(proc, "memory_info", None)
            create_time, _ = _safe_attr(proc, "create_time", None)

            if denied_name or denied_exe or denied_user or denied_mem:
                access_denied_count += 1

            rss_mb = round(mem_info.rss / (1024 * 1024), 2) if mem_info else 0.0
            started_utc = (
                datetime.datetime.fromtimestamp(create_time, tz=datetime.timezone.utc).isoformat()
                if create_time
                else None
            )

            proc_name = str(name or "unknown")
            temp_exec = _is_temp_executable(exe)

            entry = {
                "pid": pid,
                "name": proc_name,
                "exe": exe or "Access Denied" if denied_exe else (exe or "—"),
                "username": username or ("Restricted" if denied_user else "—"),
                "status": str(status or "unknown"),
                "memory_mb": rss_mb,
                "started_utc": started_utc,
                "temp_executable": temp_exec,
                "restricted": denied_exe or denied_user,
            }
            processes.append(entry)

            # Evaluate non-destructive indicators
            lower_name = proc_name.lower()
            if lower_name in _LEGACY_SERVICE_PROCESSES:
                meta = _LEGACY_SERVICE_PROCESSES[lower_name]
                findings.append({
                    "title": f"Insecure service process running: {proc_name} (PID {pid})",
                    "severity": meta["severity"],
                    "risk_score": 9.2,
                    "description": meta["reason"],
                    "affected_component": f"process:{proc_name}:{pid}",
                    "remediation": meta["remediation"],
                    "evidence": {"pid": pid, "name": proc_name, "exe": entry["exe"]},
                })
            elif temp_exec:
                findings.append({
                    "title": f"Process running from temporary directory: {proc_name} (PID {pid})",
                    "severity": "MEDIUM",
                    "risk_score": 5.5,
                    "description": (
                        f"Executable '{exe}' is running from a temporary folder. "
                        "Legitimate installers sometimes use temp directories briefly, "
                        "but persistent processes here warrant verification."
                    ),
                    "affected_component": f"process:{proc_name}:{pid}",
                    "remediation": (
                        "Verify the digital signature and origin of the executable before taking action. "
                        "Move trusted tools to a standard installation directory."
                    ),
                    "evidence": {"pid": pid, "name": proc_name, "exe": exe},
                })

        except (psutil.NoSuchProcess, psutil.ZombieProcess):
            continue
        except psutil.AccessDenied:
            access_denied_count += 1
            continue

    processes.sort(key=lambda p: p["memory_mb"], reverse=True)

    return {
        "processes": processes[:limit],
        "total_count": total_count,
        "displayed_count": min(len(processes), limit),
        "access_denied_count": access_denied_count,
        "requires_admin": access_denied_count > 0,
        "findings": findings,
    }
