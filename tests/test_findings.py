"""
Tests for the 5-point Remediation Service and Unified Findings Explorer blueprint.
"""
from __future__ import annotations

import json

from app.extensions import db
from app.models.finding import Finding
from app.models.remediation import Remediation
from app.models.scan import Scan
from app.services.remediation_service import (
    backfill_missing_remediations,
    build_five_point_guide,
    get_platform_verification_commands,
)


def _seed_sample_findings() -> tuple[Finding, Finding]:
    scan = Scan(scan_type="network", target="192.168.1.10", status="completed", execution_time_sec=1.1)
    db.session.add(scan)
    db.session.flush()

    f_net = Finding(
        scan_id=scan.id,
        category="network",
        title="Open port 23 (Telnet)",
        severity="CRITICAL",
        risk_score=9.5,
        description="Telnet sends credentials in plaintext.",
        affected_component="192.168.1.10:23",
        evidence=json.dumps({"details": {"port": 23}, "remediation_hint": "Disable Telnet and switch to SSH."}),
    )
    f_fw = Finding(
        scan_id=scan.id,
        category="system",
        title="Windows Firewall Public profile is OFF",
        severity="HIGH",
        risk_score=7.8,
        description="Public firewall profile disabled.",
        affected_component="Windows Firewall (Public)",
        evidence=json.dumps({"remediation_hint": "Enable the Public firewall profile."}),
    )
    db.session.add_all([f_net, f_fw])
    db.session.commit()
    return f_net, f_fw


# ---------------------------------------------------------------------------
# Remediation Service
# ---------------------------------------------------------------------------

class TestRemediationService:
    """Tests for 5-point guides and Windows/Linux verification commands."""

    def test_five_point_guide_and_platform_commands(self, app):
        with app.app_context():
            f_net, f_fw = _seed_sample_findings()

            guide = build_five_point_guide(f_net, platform_override="windows")
            assert "Open port 23" in guide["what_detected"]
            assert guide["why_matters"]
            assert guide["potential_impact"]
            assert "Disable Telnet" in guide["fix_instructions"]
            assert "Get-NetTCPConnection -LocalPort 23" in guide["windows_command"]
            assert "ss -tlnp" in guide["linux_command"]

            fw_cmds = get_platform_verification_commands(f_fw)
            assert "Get-NetFirewallProfile" in fw_cmds["windows"]
            assert "ufw status" in fw_cmds["linux"]

    def test_backfill_creates_missing_remediations_idempotently(self, app):
        with app.app_context():
            _seed_sample_findings()
            assert Remediation.query.count() == 0

            created = backfill_missing_remediations()
            assert created == 2
            assert Remediation.query.count() == 2

            # Running a second time creates 0 duplicates
            assert backfill_missing_remediations() == 0


# ---------------------------------------------------------------------------
# Findings Routes
# ---------------------------------------------------------------------------

class TestFindingsRoutes:
    """Integration tests for /findings explorer, 5-point detail, and triage updates."""

    def test_findings_index_requires_login(self, client):
        resp = client.get("/findings/")
        assert resp.status_code in (301, 302)

    def test_findings_explorer_filters_and_search(self, auth_client, app):
        with app.app_context():
            _seed_sample_findings()

        resp_all = auth_client.get("/findings/")
        assert resp_all.status_code == 200
        assert b"Open port 23 (Telnet)" in resp_all.data
        assert b"Windows Firewall Public profile is OFF" in resp_all.data

        resp_sev = auth_client.get("/findings/?severity=CRITICAL&q=Telnet")
        assert resp_sev.status_code == 200
        assert b"Open port 23 (Telnet)" in resp_sev.data
        assert b"Windows Firewall Public profile is OFF" not in resp_sev.data

    def test_finding_detail_and_status_update_syncs_remediation(self, auth_client, app):
        with app.app_context():
            f_net, _ = _seed_sample_findings()
            fid = f_net.id

        detail_resp = auth_client.get(f"/findings/{fid}")
        assert detail_resp.status_code == 200
        assert b"5-Point Security Remediation Guide" in detail_resp.data
        assert b"Get-NetTCPConnection -LocalPort 23" in detail_resp.data
        assert b"ss -tlnp" in detail_resp.data

        upd_resp = auth_client.post(
            f"/findings/{fid}/status",
            data={"status": "remediated"},
            follow_redirects=True,
        )
        assert upd_resp.status_code == 200
        assert b"Remediated" in upd_resp.data

        with app.app_context():
            updated = db.session.get(Finding, fid)
            assert updated.status == "remediated"
            rem = updated.remediations.first()
            assert rem is not None
            assert rem.is_completed is True
            assert rem.verified_at is not None

    def test_finding_invalid_status_and_404(self, auth_client, app):
        with app.app_context():
            f_net, _ = _seed_sample_findings()
            fid = f_net.id

        bad = auth_client.post(
            f"/findings/{fid}/status",
            data={"status": "hacked"},
            follow_redirects=True,
        )
        assert bad.status_code == 200
        assert b"Invalid finding status" in bad.data

        assert auth_client.get("/findings/99999").status_code == 404
