"""
Python environment package inventory auditor.

Enumerates installed distributions in the active Python environment using
``importlib.metadata`` without spawning untrusted subprocesses. Identifies
known deprecated or unmaintained packages and records exact pinned versions.
"""
from __future__ import annotations

import importlib.metadata
import json
import sys
import urllib.error
import urllib.request
from typing import Any

# Packages widely known to be deprecated, unmaintained, or superseded
_DEPRECATED_PACKAGES: dict[str, str] = {
    "pycrypto": "Unmaintained and affected by known cryptographic flaws; migrate to 'pycryptodome' or 'cryptography'.",
    "nose": "Deprecated test runner incompatible with modern Python versions; migrate to 'pytest'.",
    "django-nose": "Unmaintained integration wrapper for the deprecated nose runner.",
    "optparse-pretty": "Obsolete helper package; use standard library 'argparse'.",
    "oauth2": "Deprecated and unmaintained OAuth 1.0 library; migrate to 'authlib' or 'requests-oauthlib'.",
}


def collect_python_packages(check_pypi_outdated: bool = False, timeout: float = 2.5) -> dict[str, Any]:
    """
    Enumerate Python distributions installed in the current runtime.

    Parameters
    ----------
    check_pypi_outdated:
        When ``True``, queries PyPI JSON metadata for top packages if network
        is permitted. Disabled by default to uphold offline/local-first operation.
    timeout:
        Timeout per PyPI lookup when enabled.
    """
    seen: set[str] = set()
    packages: list[dict[str, Any]] = []
    deprecated_hits: list[dict[str, Any]] = []

    for dist in importlib.metadata.distributions():
        meta = dist.metadata
        name = (meta.get("Name") or getattr(dist, "name", None) or "").strip()
        if not name:
            continue
        norm = name.lower()
        if norm in seen:
            continue
        seen.add(norm)

        version = str(dist.version or "0.0.0").strip()
        author = (meta.get("Author") or meta.get("Maintainer") or "Python Package Index").strip()
        summary = (meta.get("Summary") or "").strip()[:160]
        try:
            location = str(dist.locate_file(""))
        except Exception:
            location = sys.prefix

        is_deprecated = norm in _DEPRECATED_PACKAGES
        deprecation_note = _DEPRECATED_PACKAGES.get(norm, "")

        latest_version: str | None = None
        if check_pypi_outdated:
            latest_version = _fetch_pypi_latest_version(name, timeout=timeout)

        entry = {
            "name": name,
            "version": version,
            "publisher": author or "PyPI",
            "install_location": location,
            "ecosystem": "pypi",
            "source": "importlib.metadata",
            "summary": summary,
            "deprecated": is_deprecated,
            "deprecation_note": deprecation_note,
            "latest_version": latest_version,
        }
        packages.append(entry)

        if is_deprecated:
            deprecated_hits.append({
                "title": f"Deprecated Python package installed: {name} ({version})",
                "severity": "MEDIUM",
                "risk_score": 5.5,
                "description": deprecation_note,
                "affected_component": f"pypi:{name}=={version}",
                "remediation": deprecation_note,
                "evidence": {"package": name, "version": version, "source": "local_deprecation_list"},
            })

    packages.sort(key=lambda p: p["name"].lower())

    return {
        "python_version": sys.version.split()[0],
        "executable": sys.executable,
        "packages": packages,
        "total_count": len(packages),
        "deprecated_findings": deprecated_hits,
    }


def _fetch_pypi_latest_version(package_name: str, timeout: float = 2.5) -> str | None:
    """Optionally query PyPI JSON API for latest release version; returns None offline."""
    url = f"https://pypi.org/pypi/{package_name}/json"
    req = urllib.request.Request(url, headers={"User-Agent": "AutoShield-Pakistan/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="ignore"))
            return str(data.get("info", {}).get("version", "")) or None
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, OSError):
        return None
