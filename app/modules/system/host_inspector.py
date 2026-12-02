"""
Host OS and resource telemetry inspector using psutil and platform helpers.

Collects non-sensitive system configuration metadata, uptime, CPU, memory,
and mounted disk utilization to establish a baseline for security auditing.
"""
from __future__ import annotations

import datetime
import os
import time
from typing import Any

import psutil

from app.utils.platform_helpers import get_os_type, get_system_metadata, is_admin


def _format_uptime(seconds: float) -> str:
    """Return human-readable uptime string from seconds."""
    total_seconds = max(0, int(seconds))
    days, remainder = divmod(total_seconds, 86400)
    hours, remainder = divmod(remainder, 3600)
    minutes, secs = divmod(remainder, 60)

    parts: list[str] = []
    if days:
        parts.append(f"{days}d")
    if hours or days:
        parts.append(f"{hours}h")
    if minutes or hours or days:
        parts.append(f"{minutes}m")
    parts.append(f"{secs}s")
    return " ".join(parts)


def collect_host_telemetry() -> dict[str, Any]:
    """
    Collect baseline host OS metadata, uptime, and hardware utilization.

    Returns a dictionary safe for JSON serialization and database persistence.
    """
    meta = get_system_metadata()
    boot_ts = psutil.boot_time()
    uptime_seconds = max(0.0, time.time() - boot_ts)
    boot_dt = datetime.datetime.fromtimestamp(boot_ts, tz=datetime.timezone.utc)

    mem = psutil.virtual_memory()
    cpu_percent = psutil.cpu_percent(interval=0.1)
    cpu_logical = psutil.cpu_count(logical=True) or 1
    cpu_physical = psutil.cpu_count(logical=False) or cpu_logical

    disks: list[dict[str, Any]] = []
    for part in psutil.disk_partitions(all=False):
        try:
            usage = psutil.disk_usage(part.mountpoint)
            disks.append({
                "device": part.device,
                "mountpoint": part.mountpoint,
                "fstype": part.fstype,
                "total_gb": round(usage.total / (1024 ** 3), 2),
                "used_gb": round(usage.used / (1024 ** 3), 2),
                "free_gb": round(usage.free / (1024 ** 3), 2),
                "percent": usage.percent,
            })
        except (PermissionError, OSError):
            continue

    return {
        "os": meta.get("os", "Unknown"),
        "os_type": get_os_type(),
        "os_release": meta.get("os_release", ""),
        "os_version": meta.get("os_version", ""),
        "architecture": meta.get("architecture", ""),
        "processor": meta.get("processor", ""),
        "hostname": meta.get("hostname", "localhost"),
        "is_admin": is_admin(),
        "python_version": os.sys.version.split()[0],
        "boot_time_utc": boot_dt.isoformat(),
        "uptime_seconds": round(uptime_seconds, 1),
        "uptime_human": _format_uptime(uptime_seconds),
        "cpu_logical": cpu_logical,
        "cpu_physical": cpu_physical,
        "cpu_percent": cpu_percent,
        "memory_total_gb": round(mem.total / (1024 ** 3), 2),
        "memory_used_gb": round(mem.used / (1024 ** 3), 2),
        "memory_available_gb": round(mem.available / (1024 ** 3), 2),
        "memory_percent": mem.percent,
        "disks": disks,
        "collected_at_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }
