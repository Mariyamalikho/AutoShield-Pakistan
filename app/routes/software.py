"""
Software Inventory & Advisory Auditor — Flask blueprint.

Exposes:
  GET  /software/            — Launch page & recent software inventory audits
  POST /software/scan        — Enumerate OS + Python packages and match local advisories
  GET  /software/audit/<id>  — View filterable software inventory & advisory report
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
from app.models.asset import Asset
from app.models.audit_log import AuditLog
from app.models.finding import Finding
from app.models.scan import Scan, ScanResult
from app.modules.software.advisory_matcher import (
    load_advisory_feed,
    match_inventory_against_advisories,
)
from app.modules.software.os_inventory import collect_os_software_inventory
from app.modules.software.python_inventory import collect_python_packages

software_bp = Blueprint("software", __name__, url_prefix="/software")


def _upsert_local_asset(hostname: str) -> Asset:
    """Find or create the local Asset catalog entry for *hostname*."""
    asset = Asset.query.filter_by(hostname=hostname).first()
    os_summary = f"{platform.system()} {platform.release()}"
    if asset is None:
        asset = Asset(
            name=hostname,
            asset_type="local_system",
            hostname=hostname,
            os_info=os_summary,
            environment="Internal",
            description="Local workstation registered during software inventory audit.",
        )
        db.session.add(asset)
        db.session.flush()
    else:
        asset.os_info = os_summary
    return asset


def _persist_software_audit(
    os_report: dict[str, Any],
    py_report: dict[str, Any],
    matched_report: dict[str, Any],
    elapsed_sec: float,
) -> Scan:
    """Persist software inventory catalog snapshot and CVE findings to SQLite."""
    now = datetime.now(timezone.utc)
    hostname = platform.node() or "localhost"
    asset = _upsert_local_asset(hostname)

    scan = Scan(
        scan_type="software",
        target=hostname,
        status="completed",
        asset_id=asset.id,
        user_id=current_user.id if current_user.is_authenticated else None,
        started_at=now,
        completed_at=now,
        execution_time_sec=round(elapsed_sec, 2),
    )
    db.session.add(scan)
    db.session.flush()

    snapshot = {
        "os_source": os_report.get("source"),
        "os_count": os_report.get("total_count", 0),
        "python_version": py_report.get("python_version"),
        "python_count": py_report.get("total_count", 0),
        "intelligence_source": matched_report.get("intelligence_source"),
        "intelligence_last_updated": matched_report.get("intelligence_last_updated"),
        "intelligence_disclaimer": matched_report.get("intelligence_disclaimer"),
        "total_items": matched_report.get("total_items", 0),
        "status_counts": matched_report.get("status_counts", {}),
        "errors": os_report.get("errors", []),
        "items": matched_report.get("items", []),
    }
    db.session.add(ScanResult(
        scan_id=scan.id,
        component_name="software_inventory",
        raw_data_json=json.dumps(snapshot),
        status="ok",
    ))

    findings = matched_report.get("findings", [])
    for item in findings:
        db.session.add(Finding(
            scan_id=scan.id,
            category="software",
            title=item["title"],
            severity=item["severity"],
            risk_score=float(item.get("risk_score", 5.0)),
            description=item["description"],
            evidence=json.dumps({
                "details": item.get("evidence", {}),
                "remediation_hint": item.get("remediation", ""),
            }),
            affected_component=item.get("affected_component", "Installed Software"),
        ))

    if current_user.is_authenticated:
        db.session.add(AuditLog(
            user_id=current_user.id,
            action="SOFTWARE_INVENTORY_AUDIT",
            target_resource=hostname,
            details=(
                f"Inventoried {matched_report.get('total_items', 0)} software/package entries "
                f"in scan #{scan.id} ({len(findings)} advisory findings)."
            ),
            ip_address=request.remote_addr,
        ))

    db.session.commit()
    return scan


@software_bp.route("/", methods=["GET"])
@login_required
def index():
    """Render the Software Inventory Auditor dashboard."""
    feed = load_advisory_feed()
    recent_audits = (
        Scan.query.filter_by(scan_type="software")
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "software/index.html",
        advisory_feed=feed,
        recent_audits=recent_audits,
    )


@software_bp.route("/scan", methods=["POST"])
@login_required
def scan():
    """Execute read-only OS software and Python package inventory audit."""
    if not request.form.get("authorised"):
        flash(
            "You must confirm authorization to inspect installed local software and Python packages.",
            "danger",
        )
        return redirect(url_for("software.index"))

    include_pypi_online = bool(request.form.get("check_pypi_online"))

    t_start = time.monotonic()
    os_report = collect_os_software_inventory()
    py_report = collect_python_packages(check_pypi_outdated=include_pypi_online)
    matched = match_inventory_against_advisories(
        os_items=os_report.get("software", []),
        python_items=py_report.get("packages", []),
    )
    elapsed = time.monotonic() - t_start

    scan_record = _persist_software_audit(os_report, py_report, matched, elapsed)
    flash(
        f"Software inventory audit #{scan_record.id} cataloged "
        f"{matched.get('total_items', 0)} packages/applications.",
        "success",
    )
    return redirect(url_for("software.view_audit", scan_id=scan_record.id))


@software_bp.route("/audit/<int:scan_id>", methods=["GET"])
@login_required
def view_audit(scan_id: int):
    """Display persisted software inventory and advisory matching report."""
    scan_record = db.session.get(Scan, scan_id)
    if scan_record is None or scan_record.scan_type != "software":
        abort(404)

    row = scan_record.results.filter_by(component_name="software_inventory").first()
    report: dict[str, Any] = {}
    if row:
        try:
            report = json.loads(row.raw_data_json)
        except json.JSONDecodeError:
            report = {}

    items = report.get("items", [])
    publishers = sorted({str(i.get("publisher") or "Unknown") for i in items}, key=str.lower)

    return render_template(
        "software/results.html",
        scan=scan_record,
        report=report,
        items=items,
        publishers=publishers,
        status_counts=report.get("status_counts", {}),
    )
