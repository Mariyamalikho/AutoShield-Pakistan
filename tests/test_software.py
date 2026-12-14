"""
Tests for the Software Inventory & Advisory Matching module.

Covers OS software enumeration (Windows Registry mock + Linux dpkg/rpm parsing),
Python distribution inspection, semantic version matching against the offline
advisory snapshot, provenance visibility, and Flask blueprint routes.
"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from app.models.asset import Asset
from app.models.finding import Finding
from app.models.scan import Scan, ScanResult
from app.modules.software.advisory_matcher import (
    is_version_below,
    match_inventory_against_advisories,
    parse_version_tuple,
)
from app.modules.software.os_inventory import (
    _enumerate_windows_registry,
    parse_dpkg_output,
    parse_rpm_output,
)
from app.modules.software.python_inventory import collect_python_packages


# ---------------------------------------------------------------------------
# OS Inventory Tests
# ---------------------------------------------------------------------------

class TestOSInventory:
    """Tests for Windows Registry and Linux package parsers."""

    def test_parse_dpkg_and_rpm_outputs(self):
        dpkg_sample = "openssl\t3.0.13-0ubuntu3\tUbuntu Developers\ncurl\t8.5.0-2\tUbuntu Maintainers\n"
        dpkg_items = parse_dpkg_output(dpkg_sample)
        assert len(dpkg_items) == 2
        assert dpkg_items[0]["name"] == "openssl"
        assert dpkg_items[0]["ecosystem"] == "linux"

        rpm_sample = "bash\t5.1.8-9.el9\tRed Hat\n"
        rpm_items = parse_rpm_output(rpm_sample)
        assert len(rpm_items) == 1
        assert rpm_items[0]["source"] == "rpm"

    def test_windows_registry_reader_skips_system_components(self):
        fake_winreg = MagicMock()
        fake_winreg.HKEY_LOCAL_MACHINE = 1
        fake_winreg.HKEY_CURRENT_USER = 2

        root_ctx = MagicMock()
        sub_ctx_valid = MagicMock()
        sub_ctx_sys = MagicMock()

        def open_key_side_effect(hive, subkey):
            cm = MagicMock()
            if "Uninstall" in subkey and hive == 1 and "WOW6432Node" not in subkey:
                cm.__enter__.return_value = root_ctx
            elif subkey == "app1":
                cm.__enter__.return_value = sub_ctx_valid
            elif subkey == "sys1":
                cm.__enter__.return_value = sub_ctx_sys
            else:
                raise FileNotFoundError()
            return cm

        fake_winreg.OpenKey.side_effect = open_key_side_effect
        fake_winreg.QueryInfoKey.return_value = (2, 0, 0)
        fake_winreg.EnumKey.side_effect = ["app1", "sys1"]

        def query_value_side_effect(key_handle, val_name):
            if key_handle is sub_ctx_sys:
                return ("1", 1) if val_name == "SystemComponent" else ("HiddenComp", 1)
            mapping = {
                "SystemComponent": "0",
                "DisplayName": "Git",
                "DisplayVersion": "2.44.0",
                "Publisher": "The Git Development Community",
                "InstallLocation": "C:\\Program Files\\Git",
            }
            if val_name in mapping:
                return (mapping[val_name], 1)
            raise OSError("Missing")

        fake_winreg.QueryValueEx.side_effect = query_value_side_effect

        with (
            patch("app.modules.software.os_inventory.winreg", fake_winreg),
            patch("app.modules.software.os_inventory.winreg.OpenKey", side_effect=open_key_side_effect, create=True),
        ):
            report = _enumerate_windows_registry()

        assert report["total_count"] == 1
        assert report["software"][0]["name"] == "Git"
        assert report["software"][0]["version"] == "2.44.0"


# ---------------------------------------------------------------------------
# Python Inventory Tests
# ---------------------------------------------------------------------------

class TestPythonInventory:
    """Tests for collect_python_packages."""

    def test_collect_python_packages_flags_deprecated_package(self):
        fake_pycrypto = MagicMock()
        fake_pycrypto.metadata = {"Name": "pycrypto", "Author": "Legacy", "Summary": "Crypto"}
        fake_pycrypto.version = "2.6.1"
        fake_pycrypto.locate_file.return_value = "C:\\venv\\Lib\\site-packages"

        fake_pytest = MagicMock()
        fake_pytest.metadata = {"Name": "pytest", "Author": "pytest-dev", "Summary": "Testing"}
        fake_pytest.version = "9.0.0"
        fake_pytest.locate_file.return_value = "C:\\venv\\Lib\\site-packages"

        with patch("app.modules.software.python_inventory.importlib.metadata.distributions", return_value=[fake_pycrypto, fake_pytest]):
            report = collect_python_packages(check_pypi_outdated=False)

        assert report["total_count"] == 2
        assert len(report["deprecated_findings"]) == 1
        assert "pycrypto" in report["deprecated_findings"][0]["title"]


# ---------------------------------------------------------------------------
# Advisory Matcher Tests
# ---------------------------------------------------------------------------

class TestAdvisoryMatcher:
    """Tests for version matching and advisory provenance."""

    def test_version_comparisons(self):
        assert parse_version_tuple("2.44.0") == (2, 44, 0)
        assert is_version_below("2.2.0", "2.3.2") is True
        assert is_version_below("3.1.0", "2.3.2") is False
        assert is_version_below("unknown", "2.3.2") is None

    def test_differentiates_vulnerable_outdated_and_clean(self):
        os_items = [
            {
                "name": "Git",
                "version": "2.44.0",
                "publisher": "Git",
                "install_location": "C:\\Program Files\\Git",
                "ecosystem": "windows",
            },
            {
                "name": "7-Zip",
                "version": "24.09",
                "publisher": "Igor Pavlov",
                "install_location": "C:\\Program Files\\7-Zip",
                "ecosystem": "windows",
            },
        ]
        py_items = [
            {
                "name": "flask",
                "version": "3.1.0",
                "publisher": "Pallets",
                "install_location": "/venv",
                "ecosystem": "pypi",
                "deprecated": False,
                "latest_version": "3.1.2",
            },
            {
                "name": "pycrypto",
                "version": "2.6.1",
                "publisher": "Legacy",
                "install_location": "/venv",
                "ecosystem": "pypi",
                "deprecated": True,
                "deprecation_note": "Use cryptography instead.",
            },
        ]

        matched = match_inventory_against_advisories(os_items, py_items)

        assert matched["intelligence_last_updated"] == "2026-12-15"
        assert "AutoShield Local Advisory Snapshot" in matched["intelligence_source"]

        statuses = {item["name"]: item["advisory_status"] for item in matched["items"]}
        assert statuses["Git"] == "known_vulnerable"
        assert statuses["7-Zip"] == "no_advisory_matched"
        # Outdated Flask >= fixed_version must NOT be marked known_vulnerable
        assert statuses["flask"] == "outdated_warning"
        assert statuses["pycrypto"] == "outdated_warning"

        # Findings generated only for Git CVE and deprecated pycrypto (not patched Flask)
        assert len(matched["findings"]) == 2


# ---------------------------------------------------------------------------
# Software Routes Tests
# ---------------------------------------------------------------------------

class TestSoftwareRoutes:
    """Integration tests for /software routes and Asset/Scan persistence."""

    def test_software_index_requires_login(self, client):
        resp = client.get("/software/")
        assert resp.status_code in (301, 302)

    def test_software_scan_requires_authorisation(self, auth_client):
        resp = auth_client.post("/software/scan", data={}, follow_redirects=True)
        assert resp.status_code == 200
        assert b"authorization" in resp.data.lower()

    def test_software_scan_persists_asset_scan_and_findings(self, auth_client, app):
        fake_os = {
            "platform": "windows",
            "source": "Windows Registry",
            "software": [{
                "name": "7-Zip 24.05 (x64)",
                "version": "24.05",
                "publisher": "Igor Pavlov",
                "install_location": "C:\\Program Files\\7-Zip",
                "ecosystem": "windows",
            }],
            "total_count": 1,
            "errors": [],
        }
        fake_py = {
            "python_version": "3.15.2",
            "packages": [{
                "name": "requests",
                "version": "2.28.0",
                "publisher": "PSF",
                "install_location": "/venv",
                "ecosystem": "pypi",
                "deprecated": False,
            }],
            "total_count": 1,
            "deprecated_findings": [],
        }

        with (
            patch("app.routes.software.collect_os_software_inventory", return_value=fake_os),
            patch("app.routes.software.collect_python_packages", return_value=fake_py),
        ):
            resp = auth_client.post(
                "/software/scan",
                data={"authorised": "1"},
                follow_redirects=True,
            )

        assert resp.status_code == 200
        assert b"CVE-2023-32681" in resp.data
        assert b"2026-12-15" in resp.data

        with app.app_context():
            assert Asset.query.count() == 1
            scan = Scan.query.filter_by(scan_type="software").first()
            assert scan is not None
            assert ScanResult.query.filter_by(scan_id=scan.id).count() == 1
            assert Finding.query.filter_by(scan_id=scan.id, category="software").count() >= 1

    def test_software_unknown_audit_returns_404(self, auth_client):
        resp = auth_client.get("/software/audit/99999")
        assert resp.status_code == 404
