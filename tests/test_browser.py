"""
Tests for the Browser Extension Security Auditor module.

Uses temporary directory structures with synthetic manifest.json files to verify
Chromium discovery, __MSG_ locale resolution, permission risk classification,
strict avoidance of cookies/history/credentials, and Flask blueprint routes.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from app.models.finding import Finding
from app.models.scan import Scan
from app.modules.browser.chromium_scanner import scan_chromium_extensions
from app.modules.browser.permission_analyzer import (
    analyze_browser_extensions,
    evaluate_extension_permissions,
)


def _create_fake_extension(
    user_data_dir: Path,
    profile_name: str,
    ext_id: str,
    version: str,
    manifest: dict,
    locale_messages: dict | None = None,
) -> Path:
    """Helper to write a minimal Chromium extension directory layout."""
    ver_dir = user_data_dir / profile_name / "Extensions" / ext_id / version
    ver_dir.mkdir(parents=True, exist_ok=True)
    (ver_dir / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")

    if locale_messages is not None:
        loc_dir = ver_dir / "_locales" / "en"
        loc_dir.mkdir(parents=True, exist_ok=True)
        (loc_dir / "messages.json").write_text(json.dumps(locale_messages), encoding="utf-8")

    return ver_dir


# ---------------------------------------------------------------------------
# Chromium Manifest Scanner
# ---------------------------------------------------------------------------

class TestChromiumScanner:
    """Tests for scan_chromium_extensions."""

    def test_discovers_latest_version_and_resolves_locale_name(self, tmp_path: Path):
        chrome_dir = tmp_path / "Chrome" / "User Data"

        # Older version (should be skipped in favour of 2.1.0)
        _create_fake_extension(
            chrome_dir,
            "Default",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "1.0.0_0",
            {"name": "Old Extension", "version": "1.0.0", "manifest_version": 2, "permissions": ["storage"]},
        )
        # Newer version using __MSG_extName__
        _create_fake_extension(
            chrome_dir,
            "Default",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "2.1.0_0",
            {
                "name": "__MSG_extName__",
                "default_locale": "en",
                "version": "2.1.0",
                "manifest_version": 3,
                "permissions": ["clipboardRead", "storage"],
                "host_permissions": ["<all_urls>"],
            },
            locale_messages={"extName": {"message": "Doc Helper Pro"}},
        )

        # Create sensitive profile files that scanner MUST never touch
        (chrome_dir / "Default" / "Cookies").write_text("SECRET_COOKIE_DATA", encoding="utf-8")
        (chrome_dir / "Default" / "Login Data").write_text("SECRET_LOGIN_DATA", encoding="utf-8")

        report = scan_chromium_extensions(browser_dirs={"Google Chrome": chrome_dir})

        assert report["profiles_scanned"] == 1
        assert report["total_extensions"] == 1
        ext = report["extensions"][0]
        assert ext["name"] == "Doc Helper Pro"
        assert ext["version"] == "2.1.0"
        assert ext["manifest_version"] == 3
        assert "<all_urls>" in ext["host_permissions"]
        assert "clipboardRead" in ext["permissions"]


# ---------------------------------------------------------------------------
# Permission Risk Analyzer
# ---------------------------------------------------------------------------

class TestPermissionAnalyzer:
    """Tests for evaluate_extension_permissions and analyze_browser_extensions."""

    def test_flags_all_urls_and_webrequest_blocking_as_high(self):
        ext = {
            "browser": "Google Chrome",
            "profile": "Default",
            "extension_id": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            "name": "Traffic Inspector",
            "version": "1.2.0",
            "manifest_version": 2,
            "permissions": ["webRequestBlocking", "clipboardRead"],
            "host_permissions": ["<all_urls>"],
        }
        evaluated = evaluate_extension_permissions(ext)

        assert evaluated["severity"] == "HIGH"
        assert evaluated["risk_score"] >= 7.0
        flagged_names = [f["permission"] for f in evaluated["flagged_permissions"]]
        assert "<all_urls>" in flagged_names
        assert "webRequestBlocking" in flagged_names
        assert "Manifest V2" in flagged_names

    def test_minimal_extension_scores_info(self):
        ext = {
            "browser": "Microsoft Edge",
            "profile": "Profile 1",
            "extension_id": "cccccccccccccccccccccccccccccccc",
            "name": "Dark Reader Minimal",
            "version": "3.0.0",
            "manifest_version": 3,
            "permissions": ["storage", "activeTab"],
            "host_permissions": [],
        }
        evaluated = evaluate_extension_permissions(ext)
        assert evaluated["severity"] == "INFO"
        assert evaluated["risk_score"] == 0.0

    def test_analyze_browser_extensions_generates_non_accusatory_findings(self):
        scan_report = {
            "browsers_scanned": ["Google Chrome"],
            "profiles_scanned": 1,
            "extensions": [{
                "browser": "Google Chrome",
                "profile": "Default",
                "extension_id": "dddddddddddddddddddddddddddddddd",
                "name": "Broad Utility",
                "version": "1.0",
                "manifest_version": 3,
                "permissions": ["history"],
                "host_permissions": ["https://*/*"],
            }],
            "errors": [],
        }
        analyzed = analyze_browser_extensions(scan_report)
        assert analyzed["severity_counts"]["HIGH"] == 1
        assert len(analyzed["findings"]) == 1
        assert "do not confirm malicious intent" in analyzed["findings"][0]["description"].lower()


# ---------------------------------------------------------------------------
# Browser Routes
# ---------------------------------------------------------------------------

class TestBrowserRoutes:
    """Integration tests for /browser routes and persistence."""

    def test_browser_index_requires_login(self, client):
        resp = client.get("/browser/")
        assert resp.status_code in (301, 302)

    def test_browser_scan_requires_authorisation(self, auth_client):
        resp = auth_client.post("/browser/scan", data={}, follow_redirects=True)
        assert resp.status_code == 200
        assert b"authorization" in resp.data.lower()

    def test_browser_scan_persists_and_renders_results(self, auth_client, app, tmp_path: Path):
        fake_chrome = tmp_path / "Chrome" / "User Data"
        _create_fake_extension(
            fake_chrome,
            "Default",
            "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
            "1.0.0",
            {
                "name": "Sample Clipper",
                "version": "1.0.0",
                "manifest_version": 3,
                "permissions": ["clipboardRead"],
                "host_permissions": ["<all_urls>"],
            },
        )

        with patch("app.routes.browser.get_chromium_user_data_dirs", return_value={"Google Chrome": fake_chrome}):
            # Inject patched directories through scan_chromium_extensions
            with patch(
                "app.routes.browser.scan_chromium_extensions",
                return_value=scan_chromium_extensions({"Google Chrome": fake_chrome}),
            ):
                resp = auth_client.post(
                    "/browser/scan",
                    data={"authorised": "1"},
                    follow_redirects=True,
                )

        assert resp.status_code == 200
        assert b"Sample Clipper" in resp.data
        assert b"&lt;all_urls&gt;" in resp.data

        with app.app_context():
            scan = Scan.query.filter_by(scan_type="browser").first()
            assert scan is not None
            assert Finding.query.filter_by(scan_id=scan.id, category="browser").count() == 1

    def test_browser_unknown_audit_returns_404(self, auth_client):
        resp = auth_client.get("/browser/audit/99999")
        assert resp.status_code == 404
