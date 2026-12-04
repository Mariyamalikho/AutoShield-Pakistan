"""
System Security Auditor — Flask blueprint.

Exposes:
  GET  /system/               — Auditor launch page & recent host audits
  POST /system/audit          — Execute read-only local system audit and persist findings
  GET  /system/audit/<id>     — View detailed results of a persisted system audit
"""
from __future__ import annotations

import json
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
from app.modules.system.firewall_auditor import inspect_firewall
from app.modules.system.host_inspector import collect_host_telemetry
from app.modules.system.process_auditor import enumerate_processes
from app.modules.system.service_auditor import inspect_security_services
from app.modules.system.socket_auditor import inspect_listening_sockets
from app.utils.platform_helpers import get_system_metadata

system_bp = Blueprint("system", __name__, url_prefix="/system")

_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFORMATIONAL": 4, "INFO": 4}


def _persist_system_audit(
    telemetry: dict[str, Any],
    proc_report: dict[str, Any],
    socket_report: dict[str, Any],
    firewall_report: dict[str, Any],
    service_report: dict[str, Any],
    elapsed_sec: float,
) -> Scan:
    """Persist system audit telemetry, raw component snapshots, and findings to SQLite."""
    now = datetime.now(timezone.utc)
    hostname = telemetry.get("hostname") or "localhost"

    scan = Scan(
        scan_type="system",
        target=hostname,
        status="completed",
        user_id=current_user.id if current_user.is_authenticated else None,
        started_at=now,
        completed_at=now,
        execution_time_sec=round(elapsed_sec, 2),
    )
    db.session.add(scan)
    db.session.flush()

    components = [
        ("host_telemetry", telemetry),
        ("process_inventory", {
            "total_count": proc_report.get("total_count", 0),
            "displayed_count": proc_report.get("displayed_count", 0),
            "access_denied_count": proc_report.get("access_denied_count", 0),
            "requires_admin": proc_report.get("requires_admin", False),
            "processes": proc_report.get("processes", []),
        }),
        ("listening_sockets", {
            "total_listening": socket_report.get("total_listening", 0),
            "wildcard_count": socket_report.get("wildcard_count", 0),
            "requires_admin": socket_report.get("requires_admin", False),
            "sockets": socket_report.get("sockets", []),
        }),
        ("firewall_status", {
            "platform": firewall_report.get("platform"),
            "supported": firewall_report.get("supported"),
            "backend": firewall_report.get("backend"),
            "overall_status": firewall_report.get("overall_status"),
            "profiles": firewall_report.get("profiles", {}),
            "requires_admin": firewall_report.get("requires_admin", False),
            "warning": firewall_report.get("warning"),
        }),
        ("security_services", {
            "platform": service_report.get("platform"),
            "requires_admin": service_report.get("requires_admin", False),
            "services": service_report.get("services", []),
        }),
    ]

    for comp_name, payload in components:
        db.session.add(ScanResult(
            scan_id=scan.id,
            component_name=comp_name,
            raw_data_json=json.dumps(payload),
            status="ok",
        ))

    all_findings = (
        proc_report.get("findings", [])
        + socket_report.get("findings", [])
        + firewall_report.get("findings", [])
        + service_report.get("findings", [])
    )

    for item in all_findings:
        evidence_payload = {
            "details": item.get("evidence", {}),
            "remediation_hint": item.get("remediation", ""),
        }
        db.session.add(Finding(
            scan_id=scan.id,
            category="system",
            title=item["title"],
            severity=item["severity"],
            risk_score=float(item.get("risk_score", 5.0)),
            description=item["description"],
            evidence=json.dumps(evidence_payload),
            affected_component=item.get("affected_component", hostname),
        ))

    if current_user.is_authenticated:
        db.session.add(AuditLog(
            user_id=current_user.id,
            action="SYSTEM_AUDIT_COMPLETED",
            target_resource=hostname,
            details=f"Completed local system audit #{scan.id} with {len(all_findings)} findings.",
            ip_address=request.remote_addr,
        ))

    db.session.commit()
    return scan


def _extract_components(scan: Scan) -> dict[str, dict[str, Any]]:
    """Decode ScanResult rows for a system scan keyed by component_name."""
    decoded: dict[str, dict[str, Any]] = {}
    for row in scan.results.all():
        try:
            decoded[row.component_name] = json.loads(row.raw_data_json)
        except json.JSONDecodeError:
            decoded[row.component_name] = {}
    return decoded


@system_bp.route("/", methods=["GET"])
@login_required
def index():
    """Render the System Security Auditor landing page."""
    meta = get_system_metadata()
    recent_audits = (
        Scan.query.filter_by(scan_type="system")
        .order_by(Scan.started_at.desc())
        .limit(10)
        .all()
    )
    return render_template(
        "system/index.html",
        system_meta=meta,
        recent_audits=recent_audits,
    )


@system_bp.route("/audit", methods=["POST"])
@login_required
def run_audit():
    """Run a read-only local system audit after explicit user authorization."""
    if not request.form.get("authorised"):
        flash(
            "You must confirm local system inspection authorization before starting an audit.",
            "danger",
        )
        return redirect(url_for("system.index"))

    t_start = time.monotonic()
    telemetry = collect_host_telemetry()
    proc_report = enumerate_processes(limit=150)
    socket_report = inspect_listening_sockets()
    firewall_report = inspect_firewall()
    service_report = inspect_security_services()
    elapsed = time.monotonic() - t_start

    scan = _persist_system_audit(
        telemetry=telemetry,
        proc_report=proc_report,
        socket_report=socket_report,
        firewall_report=firewall_report,
        service_report=service_report,
        elapsed_sec=elapsed,
    )

    flash(f"System audit #{scan.id} completed for {telemetry.get('hostname', 'localhost')}.", "success")
    return redirect(url_for("system.view_audit", scan_id=scan.id))


@system_bp.route("/audit/<int:scan_id>", methods=["GET"])
@login_required
def view_audit(scan_id: int):
    """Render stored results for a completed system audit."""
    scan = db.session.get(Scan, scan_id)
    if scan is None or scan.scan_type != "system":
        abort(404)

    components = _extract_components(scan)
    telemetry = components.get("host_telemetry", {})
    proc_data = components.get("process_inventory", {})
    socket_data = components.get("listening_sockets", {})
    firewall_data = components.get("firewall_status", {})
    service_data = components.get("security_services", {})

    findings = scan.findings.all()
    findings.sort(key=lambda f: _SEVERITY_ORDER.get(f.severity, 99))

    parsed_findings: list[dict[str, Any]] = []
    for f in findings:
        remediation_hint = ""
        if f.evidence:
            try:
                ev = json.loads(f.evidence)
                remediation_hint = ev.get("remediation_hint", "")
            except json.JSONDecodeError:
                pass
        parsed_findings.append({
            "id": f.id,
            "title": f.title,
            "severity": f.severity,
            "risk_score": f.risk_score,
            "description": f.description,
            "affected_component": f.affected_component,
            "remediation_hint": remediation_hint,
        })

    requires_admin = any([
        not telemetry.get("is_admin", True),
        proc_data.get("requires_admin", False),
        socket_data.get("requires_admin", False),
        firewall_data.get("requires_admin", False),
        service_data.get("requires_admin", False),
    ])

    return render_template(
        "system/results.html",
        scan=scan,
        telemetry=telemetry,
        proc_data=proc_data,
        socket_data=socket_data,
        firewall_data=firewall_data,
        service_data=service_data,
        findings=parsed_findings,
        requires_admin=requires_admin,
    )
