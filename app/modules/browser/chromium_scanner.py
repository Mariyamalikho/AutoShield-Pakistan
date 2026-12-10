"""
Chromium-based browser extension manifest parser.

Inspects ONLY extension manifest files (<Profile>/Extensions/<id>/<ver>/manifest.json)
and optional locale message files to resolve display names. Explicitly excludes
browser cookies, saved credentials, history, web storage, and session databases.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

from app.utils.platform_helpers import get_os_type

_MSG_TOKEN_RE = re.compile(r"^__MSG_([A-Za-z0-9_@]+)__$")


def get_chromium_user_data_dirs() -> dict[str, Path]:
    """Return candidate Chromium User Data directories for the active OS."""
    os_type = get_os_type()
    candidates: dict[str, Path] = {}

    if os_type == "windows":
        local_app = Path(os.getenv("LOCALAPPDATA", ""))
        if str(local_app):
            candidates = {
                "Google Chrome": local_app / "Google" / "Chrome" / "User Data",
                "Microsoft Edge": local_app / "Microsoft" / "Edge" / "User Data",
                "Brave Browser": local_app / "BraveSoftware" / "Brave-Browser" / "User Data",
            }
    elif os_type == "linux":
        home = Path.home()
        cfg = home / ".config"
        candidates = {
            "Google Chrome": cfg / "google-chrome",
            "Chromium": cfg / "chromium",
            "Microsoft Edge": cfg / "microsoft-edge",
            "Brave Browser": cfg / "BraveSoftware" / "Brave-Browser",
        }
    elif os_type == "darwin":
        app_support = Path.home() / "Library" / "Application Support"
        candidates = {
            "Google Chrome": app_support / "Google" / "Chrome",
            "Microsoft Edge": app_support / "Microsoft Edge",
            "Brave Browser": app_support / "BraveSoftware" / "Brave-Browser",
        }

    return {name: path for name, path in candidates.items() if path.is_dir()}


def _discover_profile_dirs(user_data_dir: Path) -> list[Path]:
    """Return Default and Profile * directories inside a browser User Data folder."""
    profiles: list[Path] = []
    if not user_data_dir.is_dir():
        return profiles

    try:
        for child in sorted(user_data_dir.iterdir()):
            if not child.is_dir():
                continue
            if child.name == "Default" or child.name.startswith("Profile "):
                if (child / "Extensions").is_dir():
                    profiles.append(child)
    except PermissionError:
        pass
    return profiles


def _version_sort_key(version_dir_name: str) -> tuple[int, ...]:
    """Parse dotted extension version strings for reliable sorting."""
    parts: list[int] = []
    for token in version_dir_name.split("_")[0].split("."):
        try:
            parts.append(int(token))
        except ValueError:
            parts.append(0)
    return tuple(parts)


def _resolve_localized_field(
    raw_value: str | None,
    version_dir: Path,
    default_locale: str | None = None,
) -> str:
    """Resolve __MSG_key__ manifest placeholders from _locales when present."""
    if not raw_value:
        return "Unknown Extension"
    match = _MSG_TOKEN_RE.match(raw_value.strip())
    if not match:
        return raw_value

    msg_key = match.group(1)
    locale_candidates = [loc for loc in (default_locale, "en", "en_US", "en_GB") if loc]
    locales_root = version_dir / "_locales"

    if locales_root.is_dir():
        for loc in locale_candidates:
            msg_file = locales_root / loc / "messages.json"
            if msg_file.is_file():
                try:
                    catalog = json.loads(msg_file.read_text(encoding="utf-8", errors="ignore"))
                    for k, entry in catalog.items():
                        if k.lower() == msg_key.lower() and isinstance(entry, dict):
                            resolved = entry.get("message")
                            if resolved:
                                return str(resolved)
                except (OSError, json.JSONDecodeError):
                    continue

    return raw_value


def parse_extension_manifest(
    manifest_path: Path,
    browser_name: str,
    profile_name: str,
    extension_id: str,
) -> dict[str, Any] | None:
    """
    Parse a single extension ``manifest.json`` safely.

    Returns normalized metadata or ``None`` if unreadable or invalid JSON.
    """
    if manifest_path.name != "manifest.json" or not manifest_path.is_file():
        return None

    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8", errors="ignore"))
    except (OSError, json.JSONDecodeError):
        return None

    if not isinstance(data, dict):
        return None

    version_dir = manifest_path.parent
    default_locale = data.get("default_locale")
    name = _resolve_localized_field(data.get("name"), version_dir, default_locale)
    desc = _resolve_localized_field(data.get("description", ""), version_dir, default_locale)
    if desc == "Unknown Extension":
        desc = ""

    permissions = [str(p) for p in data.get("permissions", []) if isinstance(p, str)]
    host_permissions = [str(p) for p in data.get("host_permissions", []) if isinstance(p, str)]
    optional_permissions = [str(p) for p in data.get("optional_permissions", []) if isinstance(p, str)]

    # In Manifest V2, URL match patterns appear directly inside `permissions`
    combined_hosts: list[str] = list(host_permissions)
    api_permissions: list[str] = []
    for perm in permissions:
        if "://" in perm or perm == "<all_urls>":
            if perm not in combined_hosts:
                combined_hosts.append(perm)
        else:
            api_permissions.append(perm)

    return {
        "browser": browser_name,
        "profile": profile_name,
        "extension_id": extension_id,
        "name": name,
        "version": str(data.get("version", version_dir.name)),
        "manifest_version": data.get("manifest_version", "unknown"),
        "description": desc[:240],
        "install_path": str(version_dir),
        "permissions": api_permissions,
        "host_permissions": combined_hosts,
        "optional_permissions": optional_permissions,
    }


def scan_chromium_extensions(
    browser_dirs: dict[str, Path] | None = None,
) -> dict[str, Any]:
    """
    Discover and parse installed Chromium extensions across local profiles.

    Parameters
    ----------
    browser_dirs:
        Optional mapping ``{browser_name: user_data_path}`` (useful for testing).

    Returns
    -------
    dict[str, Any]
        ``{browsers_scanned, profiles_scanned, extensions, errors}``
    """
    roots = browser_dirs if browser_dirs is not None else get_chromium_user_data_dirs()
    extensions: list[dict[str, Any]] = []
    errors: list[str] = []
    profiles_scanned = 0

    for browser_name, user_data_dir in roots.items():
        profiles = _discover_profile_dirs(user_data_dir)
        for profile_dir in profiles:
            profiles_scanned += 1
            ext_root = profile_dir / "Extensions"
            try:
                ext_dirs = sorted(ext_root.iterdir())
            except PermissionError:
                errors.append(f"Permission denied accessing {ext_root}")
                continue

            for ext_dir in ext_dirs:
                if not ext_dir.is_dir() or ext_dir.name.lower() == "temp":
                    continue
                try:
                    ver_dirs = [d for d in ext_dir.iterdir() if d.is_dir() and (d / "manifest.json").is_file()]
                except PermissionError:
                    continue
                if not ver_dirs:
                    continue

                latest_ver = max(ver_dirs, key=lambda d: _version_sort_key(d.name))
                parsed = parse_extension_manifest(
                    manifest_path=latest_ver / "manifest.json",
                    browser_name=browser_name,
                    profile_name=profile_dir.name,
                    extension_id=ext_dir.name,
                )
                if parsed:
                    extensions.append(parsed)

    return {
        "browsers_scanned": list(roots.keys()),
        "profiles_scanned": profiles_scanned,
        "extensions": extensions,
        "total_extensions": len(extensions),
        "errors": errors,
    }
