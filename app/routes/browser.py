"""
Browser Extension Auditor — Flask blueprint.

Exposes:
  GET  /browser/             — Launch page & recent extension audit history
  POST /browser/scan         — Inspect Chromium extension manifests & permission risks
  GET  /browser/audit/<id>   — View detailed extension audit report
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
from app.modules.browser.chromium_scanner import (
    get_chromium_user_data_dirs,
    scan_chromium_extensions,
)
from app.modules.browser.permission_analyzer import analyze_browser_extensions

browser_bp = Blueprint("browser", __name__, url_prefix="/browser")


def _persist_browser_audit(report: dict[str, Any], elapsed_sec: float) -> Scan:
    """Persist extension manifest metadata and permission findings to SQLite."""
    now = datetime.now(timezone.utc)
    hostname = platform.node() or "localhost"

    scan = Scan(
        scan_type="browser",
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
        "browsers_scanned": report.get("browsers_scanned", []),
        "profiles_scanned": report.get("profiles_scanned", 0),
        "total_extensions": report.get("total_extensions", 0),
        "severity_counts": report.get("severity_counts", {}),
        "extensions": report.get("extensions", []),
        "errors": report.get("errors", []),
    }
    db.session.add(ScanResult(
        scan_id=scan.id,
        component_name="browser_extensions",
        raw_data_json=json.dumps(snapshot),
        status="ok",
    ))

    findings = report.get("findings", [])
    for item in findings:
        db.session.add(Finding(
            scan_id=scan.id,
            category="browser",
            title=item["title"],
            severity=item["severity"],
            risk_score=float(item.get("risk_score", 5.0)),
            description=item["description"],
            evidence=json.dumps({
                "details": item.get("evidence", {}),
                "remediation_hint": item.get("remediation", ""),
            }),
            affected_component=item.get("affected_component", "Browser Extensions"),
        ))

    if current_user.is_authenticated:
        db.session.add(AuditLog(
            user_id=current_user.id,
            action="BROWSER_EXTENSION_AUDIT",
            target_resource=hostname,
            details=(
                f"Audited {report.get('total_extensions', 0)} browser extensions "
                f"in scan #{scan.id} ({len(findings)} findings)."
            ),
            ip_address=request.remote_addr,
        ))

    db.session.commit()
    return scan


@browser_bp.route("/", methods=["GET"])
@login_required
def index():
    """Render the Browser Extension Auditor landing page."""
    detected_browsers = {name: str(path) for name, path in get_chromium_user_data_dirs().items()}
    recent_audits = (
        Scan.query.filter_by(scan_type="browser")
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "browser/index.html",
        detected_browsers=detected_browsers,
        recent_audits=recent_audits,
    )


@browser_bp.route("/scan", methods=["POST"])
@login_required
def scan():
    """Inspect local Chromium extension manifests after explicit authorization."""
    if not request.form.get("authorised"):
        flash(
            "You must confirm authorization to inspect local browser extension manifests.",
            "danger",
        )
        return redirect(url_for("browser.index"))

    t_start = time.monotonic()
    raw_scan = scan_chromium_extensions()
    analyzed = analyze_browser_extensions(raw_scan)
    elapsed = time.monotonic() - t_start

    scan_record = _persist_browser_audit(analyzed, elapsed)
    flash(
        f"Browser extension audit #{scan_record.id} inspected "
        f"{analyzed.get('total_extensions', 0)} extension(s).",
        "success",
    )
    return redirect(url_for("browser.view_audit", scan_id=scan_record.id))


@browser_bp.route("/audit/<int:scan_id>", methods=["GET"])
@login_required
def view_audit(scan_id: int):
    """Display persisted browser extension manifest and permission analysis."""
    scan_record = db.session.get(Scan, scan_id)
    if scan_record is None or scan_record.scan_type != "browser":
        abort(404)

    row = scan_record.results.filter_by(component_name="browser_extensions").first()
    report: dict[str, Any] = {}
    if row:
        try:
            report = json.loads(row.raw_data_json)
        except json.JSONDecodeError:
            report = {}

    return render_template(
        "browser/results.html",
        scan=scan_record,
        report=report,
        extensions=report.get("extensions", []),
        severity_counts=report.get("severity_counts", {}),
    )
