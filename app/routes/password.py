"""
Password Policy Auditor — Flask blueprint.

Exposes:
  GET  /password/                   — Auditor page, zero-knowledge tester & OS policy history
  POST /password/evaluate-pattern   — Ephemeral in-memory pattern evaluation (zero storage)
  POST /password/audit-policy       — Read-only local OS password & lockout policy audit
  GET  /password/policy/<id>        — View persisted OS policy audit report
"""
from __future__ import annotations

import json
import platform
import time
from datetime import datetime, timezone
from typing import Any

from flask import (
    Blueprint,
    abort,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required

from app.extensions import db
from app.models.audit_log import AuditLog
from app.models.finding import Finding
from app.models.scan import Scan, ScanResult
from app.modules.password.entropy import evaluate_password_ephemeral
from app.modules.password.policy_auditor import inspect_local_password_policy

password_bp = Blueprint("password", __name__, url_prefix="/password")


def _persist_policy_audit(report: dict[str, Any], elapsed_sec: float) -> Scan:
    """Persist OS password policy metrics and findings (never user passwords) to SQLite."""
    now = datetime.now(timezone.utc)
    hostname = platform.node() or "localhost"

    scan = Scan(
        scan_type="password",
        target=hostname,
        status="completed",
        user_id=current_user.id if current_user.is_authenticated else None,
        started_at=now,
        completed_at=now,
        execution_time_sec=round(elapsed_sec, 2),
    )
    db.session.add(scan)
    db.session.flush()

    snapshot = {
        "platform": report.get("platform"),
        "supported": report.get("supported"),
        "source": report.get("source"),
        "policy": report.get("policy", {}),
        "requires_admin": report.get("requires_admin", False),
        "warning": report.get("warning"),
    }
    db.session.add(ScanResult(
        scan_id=scan.id,
        component_name="os_password_policy",
        raw_data_json=json.dumps(snapshot),
        status="ok",
    ))

    findings = report.get("findings", [])
    for item in findings:
        db.session.add(Finding(
            scan_id=scan.id,
            category="password",
            title=item["title"],
            severity=item["severity"],
            risk_score=float(item.get("risk_score", 5.0)),
            description=item["description"],
            evidence=json.dumps({
                "details": item.get("evidence", {}),
                "remediation_hint": item.get("remediation", ""),
            }),
            affected_component=item.get("affected_component", "OS Password Policy"),
        ))

    if current_user.is_authenticated:
        db.session.add(AuditLog(
            user_id=current_user.id,
            action="PASSWORD_POLICY_AUDIT",
            target_resource=hostname,
            details=f"Audited local OS password policy #{scan.id} with {len(findings)} findings.",
            ip_address=request.remote_addr,
        ))

    db.session.commit()
    return scan


@password_bp.route("/", methods=["GET"])
@login_required
def index():
    """Render the Password Policy Auditor dashboard."""
    recent_audits = (
        Scan.query.filter_by(scan_type="password")
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "password/index.html",
        recent_audits=recent_audits,
        eval_result=None,
        policy_report=None,
        selected_scan=None,
    )


@password_bp.route("/evaluate-pattern", methods=["POST"])
@login_required
def evaluate_pattern():
    """
    Evaluate a user-supplied test pattern ephemerally in RAM.

    Strictly zero-knowledge: the input string is never stored, logged,
    or returned in the response.
    """
    if request.is_json:
        payload = request.get_json(silent=True) or {}
        candidate = str(payload.get("candidate", ""))
        result = evaluate_password_ephemeral(candidate)
        return jsonify(result), 200

    candidate = request.form.get("candidate", "")
    eval_result = evaluate_password_ephemeral(candidate)

    recent_audits = (
        Scan.query.filter_by(scan_type="password")
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "password/index.html",
        recent_audits=recent_audits,
        eval_result=eval_result,
        policy_report=None,
        selected_scan=None,
    )


@password_bp.route("/audit-policy", methods=["POST"])
@login_required
def audit_policy():
    """Inspect local OS password and lockout policy settings."""
    if not request.form.get("authorised"):
        flash(
            "You must confirm authorization to inspect local OS password policy settings.",
            "danger",
        )
        return redirect(url_for("password.index"))

    t_start = time.monotonic()
    report = inspect_local_password_policy()
    elapsed = time.monotonic() - t_start

    scan = _persist_policy_audit(report, elapsed)
    flash(f"Local password policy audit #{scan.id} completed.", "success")
    return redirect(url_for("password.view_policy", scan_id=scan.id))


@password_bp.route("/policy/<int:scan_id>", methods=["GET"])
@login_required
def view_policy(scan_id: int):
    """Display persisted OS password policy audit results."""
    scan = db.session.get(Scan, scan_id)
    if scan is None or scan.scan_type != "password":
        abort(404)

    row = scan.results.filter_by(component_name="os_password_policy").first()
    policy_report: dict[str, Any] = {}
    if row:
        try:
            policy_report = json.loads(row.raw_data_json)
        except json.JSONDecodeError:
            policy_report = {}

    parsed_findings: list[dict[str, Any]] = []
    for f in scan.findings.all():
        hint = ""
        if f.evidence:
            try:
                hint = json.loads(f.evidence).get("remediation_hint", "")
            except json.JSONDecodeError:
                pass
        parsed_findings.append({
            "title": f.title,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "description": f.description,
            "affected_component": f.affected_component,
            "remediation_hint": hint,
        })

    recent_audits = (
        Scan.query.filter_by(scan_type="password")
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "password/index.html",
        recent_audits=recent_audits,
        eval_result=None,
        policy_report=policy_report,
        policy_findings=parsed_findings,
        selected_scan=scan,
    )
