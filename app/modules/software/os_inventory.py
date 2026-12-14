"""
Operating-system software inventory enumerator.

Inspects installed desktop and system software using native, read-only OS
mechanisms: Windows Uninstall Registry hives (64-bit, 32-bit WOW6432Node,
and per-user HKCU) or Linux package managers (dpkg-query / rpm).
"""
from __future__ import annotations

import shutil
import subprocess
from typing import Any

from app.utils.platform_helpers import get_os_type

try:
    import winreg  # type: ignore[import-not-found]
except ImportError:
    winreg = None  # type: ignore[assignment]


_WINDOWS_UNINSTALL_PATHS: tuple[tuple[str, str], ...] = (
    ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
    ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
)


def _read_reg_value(subkey: Any, value_name: str) -> str:
    """Safely read a string value from an open Windows Registry subkey."""
    if winreg is None:
        return ""
    try:
        val, _ = winreg.QueryValueEx(subkey, value_name)
        return str(val).strip() if val is not None else ""
    except OSError:
        return ""


def _enumerate_windows_registry() -> dict[str, Any]:
    """Read installed applications from standard Windows Uninstall Registry keys."""
    if winreg is None:
        return {
            "platform": "windows",
            "source": "Windows Registry",
            "software": [],
            "errors": ["winreg module is unavailable in this Python environment."],
        }

    hive_map = {
        "HKLM": getattr(winreg, "HKEY_LOCAL_MACHINE", None),
        "HKCU": getattr(winreg, "HKEY_CURRENT_USER", None),
    }

    seen: set[tuple[str, str]] = set()
    items: list[dict[str, Any]] = []
    errors: list[str] = []

    for hive_name, reg_path in _WINDOWS_UNINSTALL_PATHS:
        hive = hive_map.get(hive_name)
        if hive is None:
            continue
        try:
            with winreg.OpenKey(hive, reg_path) as root_key:
                subkey_count, _, _ = winreg.QueryInfoKey(root_key)
                for idx in range(subkey_count):
                    try:
                        subkey_name = winreg.EnumKey(root_key, idx)
                        with winreg.OpenKey(root_key, subkey_name) as app_key:
                            sys_comp = _read_reg_value(app_key, "SystemComponent")
                            if sys_comp == "1":
                                continue
                            name = _read_reg_value(app_key, "DisplayName")
                            if not name:
                                continue
                            version = _read_reg_value(app_key, "DisplayVersion") or "Unknown"
                            publisher = _read_reg_value(app_key, "Publisher") or "Unknown"
                            install_loc = _read_reg_value(app_key, "InstallLocation")

                            dedup_key = (name.lower(), version.lower())
                            if dedup_key in seen:
                                continue
                            seen.add(dedup_key)

                            items.append({
                                "name": name,
                                "version": version,
                                "publisher": publisher,
                                "install_location": install_loc or "—",
                                "ecosystem": "windows",
                                "source": f"{hive_name}\\{reg_path}",
                            })
                    except OSError:
                        continue
        except FileNotFoundError:
            continue
        except PermissionError:
            errors.append(f"Access denied reading {hive_name}\\{reg_path}")
        except OSError as exc:
            errors.append(f"Registry read error ({hive_name}): {exc}")

    items.sort(key=lambda x: x["name"].lower())
    return {
        "platform": "windows",
        "source": "Windows Uninstall Registry (HKLM + WOW6432Node + HKCU)",
        "software": items,
        "total_count": len(items),
        "errors": errors,
    }


def parse_dpkg_output(stdout: str) -> list[dict[str, Any]]:
    """Parse ``dpkg-query -W -f='${Package}\\t${Version}\\t${Maintainer}\\n'`` output."""
    items: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        name = parts[0].strip()
        version = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "Unknown"
        publisher = parts[2].strip() if len(parts) > 2 and parts[2].strip() else "Unknown"
        items.append({
            "name": name,
            "version": version,
            "publisher": publisher,
            "install_location": "/usr",
            "ecosystem": "linux",
            "source": "dpkg-query",
        })
    return items


def parse_rpm_output(stdout: str) -> list[dict[str, Any]]:
    """Parse ``rpm -qa --qf '%{NAME}\\t%{VERSION}-%{RELEASE}\\t%{VENDOR}\\n'`` output."""
    items: list[dict[str, Any]] = []
    for line in stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        name = parts[0].strip()
        version = parts[1].strip() if len(parts) > 1 and parts[1].strip() else "Unknown"
        publisher = parts[2].strip() if len(parts) > 2 and parts[2].strip() else "Unknown"
        items.append({
            "name": name,
            "version": version,
            "publisher": publisher,
            "install_location": "/usr",
            "ecosystem": "linux",
            "source": "rpm",
        })
    return items


def _enumerate_linux_packages() -> dict[str, Any]:
    """Query installed packages via dpkg-query or rpm on Linux."""
    if shutil.which("dpkg-query"):
        try:
            res = subprocess.run(
                ["dpkg-query", "-W", "-f=${Package}\t${Version}\t${Maintainer}\n"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if res.returncode == 0:
                items = parse_dpkg_output(res.stdout)
                items.sort(key=lambda x: x["name"].lower())
                return {
                    "platform": "linux",
                    "source": "dpkg-query",
                    "software": items,
                    "total_count": len(items),
                    "errors": [],
                }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "platform": "linux",
                "source": "dpkg-query",
                "software": [],
                "total_count": 0,
                "errors": [str(exc)],
            }

    if shutil.which("rpm"):
        try:
            res = subprocess.run(
                ["rpm", "-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\t%{VENDOR}\n"],
                capture_output=True,
                text=True,
                timeout=10,
                check=False,
            )
            if res.returncode == 0:
                items = parse_rpm_output(res.stdout)
                items.sort(key=lambda x: x["name"].lower())
                return {
                    "platform": "linux",
                    "source": "rpm",
                    "software": items,
                    "total_count": len(items),
                    "errors": [],
                }
        except (OSError, subprocess.TimeoutExpired) as exc:
            return {
                "platform": "linux",
                "source": "rpm",
                "software": [],
                "total_count": 0,
                "errors": [str(exc)],
            }

    return {
        "platform": "linux",
        "source": "Unavailable",
        "software": [],
        "total_count": 0,
        "errors": ["Neither dpkg-query nor rpm is available on this Linux host."],
    }


def collect_os_software_inventory() -> dict[str, Any]:
    """Collect installed host software using platform-appropriate queries."""
    os_type = get_os_type()
    if os_type == "windows":
        return _enumerate_windows_registry()
    if os_type == "linux":
        return _enumerate_linux_packages()
    return {
        "platform": os_type,
        "source": "Unsupported",
        "software": [],
        "total_count": 0,
        "errors": [f"Automated software inventory is not implemented for '{os_type}'."],
    }
