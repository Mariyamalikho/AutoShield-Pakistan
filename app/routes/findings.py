"""
Unified Findings Explorer & Remediation Advisor — Flask blueprint.

Exposes:
  GET  /findings/               — Cross-module findings explorer with search & filters
  GET  /findings/<id>           — Detailed 5-point remediation guide & platform commands
  POST /findings/<id>/status    — Update finding triage status and remediation verification
"""
from __future__ import annotations

from datetime import datetime, time as dt_time, timezone
from typing import Any

from flask import (
    Blueprint,
    abort,
    flash,
    redirect,
    render_template,
    request,
    url_for,
)
from flask_login import current_user, login_required
from sqlalchemy import or_

from app.extensions import db
from app.models.audit_log import AuditLog
from app.models.finding import Finding
from app.modules.risk_engine.scorer import (
    RISK_SCORING_METHODOLOGY,
    SEVERITY_LEVELS,
    assess_finding_risk,
    summarize_posture,
)
from app.services.remediation_service import (
    backfill_missing_remediations,
    ensure_remediation_for_finding,
    get_platform_verification_commands,
)

findings_bp = Blueprint("findings", __name__, url_prefix="/findings")

VALID_STATUSES: tuple[str, ...] = ("open", "acknowledged", "remediated", "false_positive")
VALID_CATEGORIES: tuple[str, ...] = ("network", "system", "password", "browser", "software", "malware")
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4, "INFO": 4}


@findings_bp.route("/", methods=["GET"])
@login_required
def index():
    """Render filterable cross-module findings explorer."""
    backfill_missing_remediations()

    severity_filter = request.args.get("severity", "").strip().upper()
    category_filter = request.args.get("category", "").strip().lower()
    status_filter = request.args.get("status", "").strip().lower()
    search_query = request.args.get("q", "").strip()
    date_from_str = request.args.get("date_from", "").strip()
    date_to_str = request.args.get("date_to", "").strip()

    query = Finding.query

    if severity_filter in SEVERITY_LEVELS:
        query = query.filter(Finding.severity == severity_filter)

    if category_filter in VALID_CATEGORIES:
        query = query.filter(Finding.category == category_filter)

    if status_filter in VALID_STATUSES:
        query = query.filter(Finding.status == status_filter)

    if search_query:
        like_term = f"%{search_query}%"
        query = query.filter(
            or_(
                Finding.title.ilike(like_term),
                Finding.description.ilike(like_term),
                Finding.affected_component.ilike(like_term),
            )
        )

    if date_from_str:
        try:
            d_from = datetime.strptime(date_from_str, "%Y-%m-%d").replace(tzinfo=timezone.utc)
            query = query.filter(Finding.detected_at >= d_from)
        except ValueError:
            pass

    if date_to_str:
        try:
            d_to = datetime.combine(
                datetime.strptime(date_to_str, "%Y-%m-%d").date(),
                dt_time.max,
                tzinfo=timezone.utc,
            )
            query = query.filter(Finding.detected_at <= d_to)
        except ValueError:
            pass

    findings = query.all()
    findings.sort(
        key=lambda f: (
            _SEVERITY_ORDER.get(f.severity, 99),
            -float(f.risk_score or 0.0),
            -(f.detected_at.timestamp() if f.detected_at else 0.0),
        )
    )

    all_findings = Finding.query.all()
    from app.models.scan import Scan
    posture_summary = summarize_posture(all_findings, total_scans=Scan.query.count())

    return render_template(
        "findings/index.html",
        findings=findings,
        posture=posture_summary,
        methodology=RISK_SCORING_METHODOLOGY,
        severity_levels=SEVERITY_LEVELS,
        categories=VALID_CATEGORIES,
        statuses=VALID_STATUSES,
        filters={
            "severity": severity_filter,
            "category": category_filter,
            "status": status_filter,
            "q": search_query,
            "date_from": date_from_str,
            "date_to": date_to_str,
        },
    )


@findings_bp.route("/<int:finding_id>", methods=["GET"])
@login_required
def detail(finding_id: int):
    """Display detailed 5-point remediation advisor and copyable verification commands."""
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        abort(404)

    remediation = ensure_remediation_for_finding(finding)
    commands = get_platform_verification_commands(finding)
    risk_meta = assess_finding_risk(
        category=finding.category,
        title=finding.title,
        raw_severity=finding.severity,
        base_score=finding.risk_score,
    )

    return render_template(
        "findings/detail.html",
        finding=finding,
        remediation=remediation,
        commands=commands,
        risk_meta=risk_meta,
        methodology=RISK_SCORING_METHODOLOGY,
        statuses=VALID_STATUSES,
    )


@findings_bp.route("/<int:finding_id>/status", methods=["POST"])
@login_required
def update_status(finding_id: int):
    """Update remediation/triage status of a finding cleanly."""
    finding = db.session.get(Finding, finding_id)
    if finding is None:
        abort(404)

    new_status = request.form.get("status", "").strip().lower()
    if new_status not in VALID_STATUSES:
        flash(f"Invalid finding status '{new_status}'.", "danger")
        return redirect(url_for("findings.detail", finding_id=finding.id))

    old_status = finding.status
    finding.status = new_status

    remediation = ensure_remediation_for_finding(finding, commit=False)
    if new_status == "remediated":
        remediation.is_completed = True
        remediation.verified_at = datetime.now(timezone.utc)
    else:
        remediation.is_completed = False
        remediation.verified_at = None

    if current_user.is_authenticated:
        db.session.add(AuditLog(
            user_id=current_user.id,
            action="FINDING_STATUS_UPDATED",
            target_resource=f"finding:{finding.id}",
            details=f"Changed status of '{finding.title}' from '{old_status}' to '{new_status}'.",
            ip_address=request.remote_addr,
        ))

    db.session.commit()
    flash(f"Finding #{finding.id} marked as '{new_status.replace('_', ' ').title()}'.", "success")

    next_url = request.form.get("next", "")
    if next_url == "list":
        return redirect(url_for("findings.index"))
    return redirect(url_for("findings.detail", finding_id=finding.id))
