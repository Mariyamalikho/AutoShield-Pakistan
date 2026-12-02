"""
Unit and route tests for the System Security Auditor module.

All OS-level process, socket, service, and subprocess inspections are mocked
so tests run deterministically without elevated privileges or side effects.
"""
from __future__ import annotations

import socket
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import psutil
import pytest

from app.extensions import db
from app.models.finding import Finding
from app.models.scan import Scan, ScanResult
from app.modules.system.firewall_auditor import inspect_firewall, parse_windows_netsh_output
from app.modules.system.host_inspector import collect_host_telemetry
from app.modules.system.process_auditor import enumerate_processes
from app.modules.system.service_auditor import inspect_security_services
from app.modules.system.socket_auditor import inspect_listening_sockets


# ---------------------------------------------------------------------------
# Host Telemetry
# ---------------------------------------------------------------------------

class TestHostTelemetry:
    """Tests for collect_host_telemetry."""

    def test_collect_host_telemetry_structure(self):
        fake_mem = SimpleNamespace(total=8 * 1024**3, used=4 * 1024**3, available=4 * 1024**3, percent=50.0)
        fake_part = SimpleNamespace(device="C:\\", mountpoint="C:\\", fstype="NTFS")
        fake_usage = SimpleNamespace(total=100 * 1024**3, used=40 * 1024**3, free=60 * 1024**3, percent=40.0)

        with (
            patch("app.modules.system.host_inspector.psutil.virtual_memory", return_value=fake_mem),
            patch("app.modules.system.host_inspector.psutil.cpu_percent", return_value=12.5),
            patch("app.modules.system.host_inspector.psutil.cpu_count", side_effect=[8, 4]),
            patch("app.modules.system.host_inspector.psutil.boot_time", return_value=1_700_000_000.0),
            patch("app.modules.system.host_inspector.psutil.disk_partitions", return_value=[fake_part]),
            patch("app.modules.system.host_inspector.psutil.disk_usage", return_value=fake_usage),
        ):
            data = collect_host_telemetry()

        assert data["memory_total_gb"] == 8.0
        assert data["memory_percent"] == 50.0
        assert data["cpu_logical"] == 8
        assert data["cpu_physical"] == 4
        assert len(data["disks"]) == 1
        assert data["disks"][0]["mountpoint"] == "C:\\"
        assert "uptime_human" in data


# ---------------------------------------------------------------------------
# Process Auditor
# ---------------------------------------------------------------------------

class TestProcessAuditor:
    """Tests for enumerate_processes."""

    def _make_proc(self, pid, name, exe, username, status="running", rss=20 * 1024 * 1024, deny_exe=False):
        proc = MagicMock()
        proc.pid = pid
        proc.name.return_value = name
        if deny_exe:
            proc.exe.side_effect = psutil.AccessDenied(pid)
        else:
            proc.exe.return_value = exe
        proc.username.return_value = username
        proc.status.return_value = status
        proc.memory_info.return_value = SimpleNamespace(rss=rss)
        proc.create_time.return_value = 1_700_000_000.0
        return proc

    def test_enumerate_processes_handles_access_denied_and_excludes_secrets(self):
        normal_proc = self._make_proc(101, "python.exe", "C:\\Python\\python.exe", "labuser")
        restricted_proc = self._make_proc(4, "System", None, "SYSTEM", deny_exe=True)

        with patch("app.modules.system.process_auditor.psutil.process_iter", return_value=[normal_proc, restricted_proc]):
            report = enumerate_processes(limit=50)

        assert report["total_count"] == 2
        assert report["access_denied_count"] == 1
        assert report["requires_admin"] is True
        # Ensure cmdline and environ are never touched
        normal_proc.cmdline.assert_not_called()
        normal_proc.environ.assert_not_called()

    def test_enumerate_processes_flags_temp_directory_executable(self):
        temp_proc = self._make_proc(
            999,
            "updater.exe",
            "C:\\Users\\test\\AppData\\Local\\Temp\\updater.exe",
            "testuser",
        )
        with patch("app.modules.system.process_auditor.psutil.process_iter", return_value=[temp_proc]):
            report = enumerate_processes(limit=50)

        assert len(report["findings"]) == 1
        assert report["findings"][0]["severity"] == "MEDIUM"
        assert "temporary directory" in report["findings"][0]["title"].lower()


# ---------------------------------------------------------------------------
# Listening Sockets Auditor
# ---------------------------------------------------------------------------

class TestSocketAuditor:
    """Tests for inspect_listening_sockets."""

    def test_flags_wildcard_database_listener_but_allows_loopback(self):
        mysql_wildcard = SimpleNamespace(
            type=socket.SOCK_STREAM,
            status=psutil.CONN_LISTEN,
            laddr=SimpleNamespace(ip="0.0.0.0", port=3306),
            pid=2200,
        )
        redis_loopback = SimpleNamespace(
            type=socket.SOCK_STREAM,
            status=psutil.CONN_LISTEN,
            laddr=SimpleNamespace(ip="127.0.0.1", port=6379),
            pid=2201,
        )
        established_conn = SimpleNamespace(
            type=socket.SOCK_STREAM,
            status=psutil.CONN_ESTABLISHED,
            laddr=SimpleNamespace(ip="192.168.1.5", port=51234),
            pid=2202,
        )

        with (
            patch("app.modules.system.socket_auditor.psutil.net_connections", return_value=[mysql_wildcard, redis_loopback, established_conn]),
            patch("app.modules.system.socket_auditor._resolve_process_name", side_effect=["mysqld.exe", "redis-server"]),
        ):
            report = inspect_listening_sockets()

        assert report["total_listening"] == 2
        assert report["wildcard_count"] == 1
        assert len(report["findings"]) == 1
        assert "MySQL" in report["findings"][0]["title"]
        assert report["findings"][0]["severity"] == "HIGH"

    def test_socket_auditor_handles_access_denied_gracefully(self):
        with (
            patch("app.modules.system.socket_auditor.psutil.net_connections", side_effect=psutil.AccessDenied(0)),
            patch("app.modules.system.socket_auditor.psutil.process_iter", return_value=[]),
        ):
            report = inspect_listening_sockets()

        assert report["requires_admin"] is True
        assert report["sockets"] == []


# ---------------------------------------------------------------------------
# Firewall & Service Auditors
# ---------------------------------------------------------------------------

class TestFirewallAuditor:
    """Tests for inspect_firewall and Windows netsh parsing."""

    def test_parse_windows_netsh_output_mixed_profiles(self):
        sample = """
Domain Profile Settings:
----------------------------------------------------------------------
State                                 ON

Private Profile Settings:
----------------------------------------------------------------------
State                                 ON

Public Profile Settings:
----------------------------------------------------------------------
State                                 OFF
"""
        parsed = parse_windows_netsh_output(sample)
        assert parsed == {"Domain": "ON", "Private": "ON", "Public": "OFF"}

    def test_windows_firewall_flags_disabled_public_profile(self):
        sample = """
Domain Profile Settings:
State                                 ON
Private Profile Settings:
State                                 ON
Public Profile Settings:
State                                 OFF
"""
        with (
            patch("app.modules.system.firewall_auditor.get_os_type", return_value="windows"),
            patch("app.modules.system.firewall_auditor.shutil.which", return_value="C:\\Windows\\System32\\netsh.exe"),
            patch("app.modules.system.firewall_auditor._run_readonly", return_value=(0, sample, "")),
        ):
            report = inspect_firewall()

        assert report["overall_status"] == "partial"
        assert len(report["findings"]) == 1
        assert report["findings"][0]["severity"] == "HIGH"

    def test_linux_ufw_requires_root_warning(self):
        with (
            patch("app.modules.system.firewall_auditor.get_os_type", return_value="linux"),
            patch("app.modules.system.firewall_auditor.shutil.which", side_effect=lambda cmd: "/usr/sbin/ufw" if cmd == "ufw" else None),
            patch("app.modules.system.firewall_auditor._run_readonly", return_value=(1, "", "ERROR: You need to be root to run this script")),
        ):
            report = inspect_firewall()

        assert report["overall_status"] == "permission_denied"
        assert report["requires_admin"] is True
        assert "root" in report["warning"].lower()

    def test_windows_service_auditor_flags_stopped_defender(self):
        def fake_service_get(name):
            svc = MagicMock()
            if name == "WinDefend":
                svc.as_dict.return_value = {"status": "stopped", "start_type": "manual"}
            elif name == "mpssvc":
                svc.as_dict.return_value = {"status": "running", "start_type": "automatic"}
            else:
                svc.as_dict.return_value = {"status": "stopped", "start_type": "disabled"}
            return svc

        with (
            patch("app.modules.system.service_auditor.get_os_type", return_value="windows"),
            patch("app.modules.system.service_auditor.psutil.win_service_get", side_effect=fake_service_get, create=True),
        ):
            report = inspect_security_services()

        assert len(report["findings"]) == 1
        assert "WinDefend" in report["findings"][0]["title"]


# ---------------------------------------------------------------------------
# System Blueprint Routes
# ---------------------------------------------------------------------------

class TestSystemRoutes:
    """Integration tests for /system routes and SQLite persistence."""

    def test_system_index_requires_login(self, client):
        resp = client.get("/system/")
        assert resp.status_code in (301, 302)

    def test_system_index_renders_for_authenticated_user(self, auth_client):
        resp = auth_client.get("/system/")
        assert resp.status_code == 200
        assert b"System Security Auditor" in resp.data

    def test_system_audit_blocked_without_authorisation_checkbox(self, auth_client):
        resp = auth_client.post("/system/audit", data={}, follow_redirects=True)
        assert resp.status_code == 200
        assert b"authorization" in resp.data.lower()

    def test_system_audit_persists_scan_and_findings(self, auth_client, app):
        fake_telemetry = {
            "os": "Windows",
            "os_type": "windows",
            "os_release": "11",
            "architecture": "AMD64",
            "hostname": "LAB-HOST-01",
            "is_admin": False,
            "uptime_human": "2h 15m 0s",
            "cpu_logical": 4,
            "cpu_percent": 15.0,
            "memory_total_gb": 16.0,
            "memory_used_gb": 8.0,
            "memory_percent": 50.0,
            "disks": [],
        }
        fake_procs = {
            "processes": [{"pid": 123, "name": "app.exe", "exe": "C:\\app.exe", "username": "user", "status": "running", "memory_mb": 42.0, "temp_executable": False}],
            "total_count": 1,
            "displayed_count": 1,
            "access_denied_count": 0,
            "requires_admin": False,
            "findings": [],
        }
        fake_sockets = {
            "sockets": [{"protocol": "TCP", "ip": "0.0.0.0", "port": 3306, "scope": "wildcard", "pid": 456, "process": "mysqld.exe", "service": "MySQL", "risk_level": "HIGH"}],
            "total_listening": 1,
            "wildcard_count": 1,
            "requires_admin": False,
            "findings": [{
                "title": "MySQL listening on all interfaces (0.0.0.0:3306)",
                "severity": "HIGH",
                "risk_score": 8.2,
                "description": "Database exposed across all interfaces.",
                "affected_component": "0.0.0.0:3306 (mysqld.exe)",
                "remediation": "Bind MySQL to 127.0.0.1.",
                "evidence": {"port": 3306},
            }],
        }
        fake_firewall = {
            "platform": "windows",
            "supported": True,
            "backend": "Windows Defender Firewall (netsh)",
            "overall_status": "enabled",
            "profiles": {"Domain": "ON", "Private": "ON", "Public": "ON"},
            "requires_admin": False,
            "warning": None,
            "findings": [],
        }
        fake_services = {
            "platform": "windows",
            "services": [],
            "requires_admin": False,
            "findings": [],
        }

        with (
            patch("app.routes.system.collect_host_telemetry", return_value=fake_telemetry),
            patch("app.routes.system.enumerate_processes", return_value=fake_procs),
            patch("app.routes.system.inspect_listening_sockets", return_value=fake_sockets),
            patch("app.routes.system.inspect_firewall", return_value=fake_firewall),
            patch("app.routes.system.inspect_security_services", return_value=fake_services),
        ):
            resp = auth_client.post(
                "/system/audit",
                data={"authorised": "1"},
                follow_redirects=True,
            )

        assert resp.status_code == 200
        assert b"LAB-HOST-01" in resp.data
        assert b"MySQL listening on all interfaces" in resp.data

        with app.app_context():
            scan = Scan.query.filter_by(scan_type="system").first()
            assert scan is not None
            assert scan.target == "LAB-HOST-01"
            assert ScanResult.query.filter_by(scan_id=scan.id).count() == 5
            finding = Finding.query.filter_by(scan_id=scan.id).first()
            assert finding is not None
            assert finding.severity == "HIGH"
            assert finding.category == "system"

    def test_view_unknown_audit_returns_404(self, auth_client):
        resp = auth_client.get("/system/audit/99999")
        assert resp.status_code == 404
