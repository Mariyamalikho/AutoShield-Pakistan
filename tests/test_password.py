"""
Tests for the Zero-Knowledge Password Policy Auditor module.

Verifies entropy math, pattern detection, zero-knowledge data handling,
OS policy parsers (Windows net accounts/secedit and Linux pwquality/login.defs),
and Flask blueprint routes.
"""
from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

from app.models.audit_log import AuditLog
from app.models.finding import Finding
from app.models.scan import Scan, ScanResult
from app.modules.password.entropy import (
    calculate_pool_entropy,
    calculate_shannon_entropy,
    evaluate_password_ephemeral,
)
from app.modules.password.policy_auditor import (
    _inspect_linux_policy,
    inspect_local_password_policy,
    parse_login_defs,
    parse_net_accounts_output,
    parse_pwquality_conf,
    parse_secedit_inf,
)


# ---------------------------------------------------------------------------
# Entropy & Pattern Analyzer
# ---------------------------------------------------------------------------

class TestPasswordEntropyAnalyzer:
    """Unit tests for evaluate_password_ephemeral."""

    def test_weak_dictionary_leetspeak_flagged(self):
        secret = "P@ssw0rd1234!"
        result = evaluate_password_ephemeral(secret)

        assert result["strength_label"] in ("WEAK", "FAIR")
        assert any("dictionary" in w.lower() or "leetspeak" in w.lower() for w in result["weaknesses"])
        assert any("sequential" in w.lower() for w in result["weaknesses"])
        # Zero-knowledge: candidate string must never appear anywhere in output
        assert secret not in json.dumps(result)

    def test_keyboard_walk_and_repeats_detected(self):
        result = evaluate_password_ephemeral("qwertyaaa11")
        assert any("keyboard" in w.lower() for w in result["weaknesses"])
        assert any("repeated" in w.lower() for w in result["weaknesses"])

    def test_strong_passphrase_scores_high(self):
        secret = "Mango-River-Lantern-94!Falcon"
        result = evaluate_password_ephemeral(secret)

        assert result["strength_label"] == "STRONG"
        assert result["score_100"] >= 75
        assert result["diversity_count"] == 4
        assert secret not in json.dumps(result)

    def test_shannon_and_pool_entropy_bounds(self):
        total_bits, per_char = calculate_shannon_entropy("aaaa")
        assert total_bits == 0.0
        assert per_char == 0.0

        pool_bits, pool_size, flags = calculate_pool_entropy("Ab1!")
        assert pool_size == 95
        assert pool_bits > 20.0
        assert all(flags.values())


# ---------------------------------------------------------------------------
# OS Policy Auditors
# ---------------------------------------------------------------------------

class TestOSPasswordPolicyAuditor:
    """Tests for Windows and Linux password policy parsers."""

    def test_parse_net_accounts_and_secedit(self):
        sample_net = """
Force user logoff how long after time expires?:       Never
Minimum password age (days):                          1
Maximum password age (days):                          90
Minimum password length:                              6
Length of password history maintained:                2
Lockout threshold:                                    Never
Lockout duration (minutes):                           30
Lockout observation window (minutes):                 30
"""
        parsed = parse_net_accounts_output(sample_net)
        assert parsed["min_password_length"] == 6
        assert parsed["max_password_age_days"] == 90
        assert parsed["password_history_length"] == 2
        assert parsed["lockout_threshold"] is None

        inf = "[System Access]\nPasswordComplexity = 0\nMinimumPasswordLength = 6\n"
        sec = parse_secedit_inf(inf)
        assert sec["complexity_enabled"] is False

    def test_windows_policy_flags_short_length_and_no_lockout(self):
        sample_net = """
Minimum password length:                              6
Length of password history maintained:                3
Lockout threshold:                                    Never
"""
        with (
            patch("app.modules.password.policy_auditor.get_os_type", return_value="windows"),
            patch("app.modules.password.policy_auditor.shutil.which", side_effect=lambda c: c if c == "net" else None),
            patch("app.modules.password.policy_auditor._run_readonly", return_value=(0, sample_net, "")),
            patch("app.modules.password.policy_auditor.is_admin", return_value=False),
        ):
            report = inspect_local_password_policy()

        titles = [f["title"] for f in report["findings"]]
        assert any("only 6 characters" in t for t in titles)
        assert any("lockout threshold is disabled" in t.lower() for t in titles)
        assert report["requires_admin"] is True

    def test_linux_pwquality_and_login_defs_parsing(self, tmp_path: Path):
        pwq = tmp_path / "pwquality.conf"
        pwq.write_text("minlen = 10\ndcredit = -1\nucredit = -1\n", encoding="utf-8")

        ldefs = tmp_path / "login.defs"
        ldefs.write_text("PASS_MAX_DAYS 90\nPASS_MIN_DAYS 1\n", encoding="utf-8")

        pam = tmp_path / "common-password"
        pam.write_text("password requisite pam_pwquality.so retry=3 remember=5\n", encoding="utf-8")

        report = _inspect_linux_policy(pwquality_path=pwq, login_defs_path=ldefs, pam_paths=(pam,))
        assert report["policy"]["min_password_length"] == 10
        assert report["policy"]["complexity_enabled"] is True
        assert report["policy"]["password_history_length"] == 5

        assert parse_pwquality_conf("minlen = 14\n")["minlen"] == 14
        assert parse_login_defs("PASS_MIN_LEN 8\n")["PASS_MIN_LEN"] == 8


# ---------------------------------------------------------------------------
# Password Routes
# ---------------------------------------------------------------------------

class TestPasswordRoutes:
    """Integration tests verifying zero-knowledge constraints on /password."""

    def test_password_index_requires_login(self, client):
        resp = client.get("/password/")
        assert resp.status_code in (301, 302)

    def test_ephemeral_evaluation_never_stores_secret_in_db(self, auth_client, app):
        synthetic_secret = "Unique-Test-Sentinel-987!"
        resp = auth_client.post(
            "/password/evaluate-pattern",
            data={"candidate": synthetic_secret},
        )
        assert resp.status_code == 200
        assert b"Evaluation Result" in resp.data
        assert synthetic_secret.encode() not in resp.data

        with app.app_context():
            assert Scan.query.count() == 0
            assert ScanResult.query.count() == 0
            assert Finding.query.count() == 0
            assert AuditLog.query.count() == 0

    def test_audit_policy_requires_authorisation_and_persists_when_confirmed(self, auth_client, app):
        blocked = auth_client.post("/password/audit-policy", data={}, follow_redirects=True)
        assert blocked.status_code == 200
        assert b"authorization" in blocked.data.lower()

        fake_report = {
            "platform": "windows",
            "supported": True,
            "source": "net accounts",
            "policy": {"min_password_length": 6, "lockout_threshold": None},
            "requires_admin": True,
            "warning": "Elevation needed for secedit",
            "findings": [{
                "title": "Minimum password length is only 6 characters",
                "severity": "HIGH",
                "risk_score": 8.0,
                "description": "Short password policy.",
                "affected_component": "OS Password Policy",
                "remediation": "Set minimum password length to 12.",
                "evidence": {"min_password_length": 6},
            }],
        }
        with patch("app.routes.password.inspect_local_password_policy", return_value=fake_report):
            resp = auth_client.post(
                "/password/audit-policy",
                data={"authorised": "1"},
                follow_redirects=True,
            )

        assert resp.status_code == 200
        assert b"Minimum password length is only 6 characters" in resp.data

        with app.app_context():
            scan = Scan.query.filter_by(scan_type="password").first()
            assert scan is not None
            assert Finding.query.filter_by(scan_id=scan.id, category="password").count() == 1
