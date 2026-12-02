"""
Listening network socket auditor using psutil.

Enumerates actively bound TCP listening sockets and UDP sockets, resolves
owning PIDs and process names, distinguishes loopback vs wildcard (0.0.0.0 / ::)
bindings, and evaluates exposure risk without modifying any system state.
"""
from __future__ import annotations

import socket
from typing import Any

import psutil

# Services that should normally bind only to localhost or require strict network isolation
_SENSITIVE_LISTENERS: dict[int, dict[str, Any]] = {
    21: {
        "service": "FTP",
        "wildcard_severity": "HIGH",
        "wildcard_score": 7.5,
        "reason": "FTP daemon accepts unencrypted connections across all network interfaces.",
        "remediation": "Disable FTP or switch to SFTP, and restrict firewall access to trusted hosts.",
    },
    23: {
        "service": "Telnet",
        "wildcard_severity": "CRITICAL",
        "wildcard_score": 9.5,
        "reason": "Telnet transmits credentials in cleartext and is exposed on all interfaces.",
        "remediation": "Disable the Telnet service immediately and replace with SSH.",
    },
    139: {
        "service": "NetBIOS",
        "wildcard_severity": "HIGH",
        "wildcard_score": 7.8,
        "reason": "NetBIOS session service is bound to all interfaces.",
        "remediation": "Disable NetBIOS over TCP/IP where unused and restrict access via host firewall.",
    },
    445: {
        "service": "SMB",
        "wildcard_severity": "HIGH",
        "wildcard_score": 8.5,
        "reason": "SMB file sharing is listening on all network interfaces.",
        "remediation": "Verify SMB signing is enabled, disable SMBv1, and block port 445 on untrusted subnets.",
    },
    2375: {
        "service": "Docker API (Unencrypted)",
        "wildcard_severity": "CRITICAL",
        "wildcard_score": 9.8,
        "reason": "Unencrypted Docker daemon API exposed on all interfaces grants root-equivalent container control.",
        "remediation": "Bind Docker daemon to a Unix socket or enable mutual TLS on port 2376.",
    },
    3306: {
        "service": "MySQL",
        "wildcard_severity": "HIGH",
        "wildcard_score": 8.2,
        "reason": "MySQL database listener is bound to all interfaces (0.0.0.0 / ::) instead of loopback.",
        "remediation": "Set 'bind-address = 127.0.0.1' in my.cnf unless remote database access is required.",
    },
    3389: {
        "service": "RDP",
        "wildcard_severity": "MEDIUM",
        "wildcard_score": 6.5,
        "reason": "Remote Desktop Protocol is listening across all interfaces.",
        "remediation": "Enforce Network Level Authentication (NLA), restrict RDP via firewall/VPN, and require MFA.",
    },
    5432: {
        "service": "PostgreSQL",
        "wildcard_severity": "HIGH",
        "wildcard_score": 8.0,
        "reason": "PostgreSQL is listening on all interfaces rather than local loopback.",
        "remediation": "Restrict listen_addresses in postgresql.conf to 'localhost' or specific private interfaces.",
    },
    6379: {
        "service": "Redis",
        "wildcard_severity": "CRITICAL",
        "wildcard_score": 9.2,
        "reason": "Redis is bound to all interfaces; default configurations frequently lack authentication.",
        "remediation": "Set 'bind 127.0.0.1 ::1' and configure a strong 'requirepass' or ACL in redis.conf.",
    },
    27017: {
        "service": "MongoDB",
        "wildcard_severity": "CRITICAL",
        "wildcard_score": 9.0,
        "reason": "MongoDB is listening across all interfaces, creating risk of unauthenticated data exposure.",
        "remediation": "Configure net.bindIp to 127.0.0.1 and enable SCRAM authentication in mongod.conf.",
    },
}

_WILDCARD_ADDRS = {"0.0.0.0", "::", "*", ""}


def _classify_binding(ip: str) -> str:
    """Classify local bind IP as wildcard, loopback, or interface."""
    if ip in _WILDCARD_ADDRS:
        return "wildcard"
    if ip == "::1" or ip.startswith("127."):
        return "loopback"
    return "interface"


def _resolve_process_name(pid: int | None, cache: dict[int, str]) -> str:
    """Look up process name by PID with caching and graceful error handling."""
    if pid is None or pid <= 0:
        return "System / Kernel"
    if pid in cache:
        return cache[pid]
    try:
        name = psutil.Process(pid).name()
    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, OSError):
        name = "Restricted"
    cache[pid] = name
    return name


def _collect_raw_connections() -> tuple[list[Any], bool]:
    """
    Retrieve system inet connections, falling back to per-process enumeration
    if global inspection raises AccessDenied.
    """
    try:
        return list(psutil.net_connections(kind="inet")), False
    except psutil.AccessDenied:
        conns: list[Any] = []
        denied = True
        for proc in psutil.process_iter(["pid"]):
            try:
                proc_conns = proc.net_connections(kind="inet")
                for c in proc_conns:
                    conns.append(c)
            except (psutil.AccessDenied, psutil.NoSuchProcess, psutil.ZombieProcess, OSError):
                continue
        return conns, denied


def inspect_listening_sockets() -> dict[str, Any]:
    """
    Enumerate listening TCP and bound UDP sockets on the local host.

    Returns
    -------
    dict[str, Any]
        ``{sockets, total_listening, wildcard_count, findings, requires_admin}``
    """
    raw_conns, requires_admin = _collect_raw_connections()
    pid_cache: dict[int, str] = {}
    seen: set[tuple[str, str, int, int | None]] = set()
    sockets: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    wildcard_count = 0

    for conn in raw_conns:
        if not conn.laddr:
            continue

        is_tcp = conn.type == socket.SOCK_STREAM
        is_udp = conn.type == socket.SOCK_DGRAM
        if is_tcp and conn.status != psutil.CONN_LISTEN:
            continue
        if not (is_tcp or is_udp):
            continue

        proto = "TCP" if is_tcp else "UDP"
        ip = getattr(conn.laddr, "ip", None) or conn.laddr[0]
        port = getattr(conn.laddr, "port", None) or conn.laddr[1]
        pid = getattr(conn, "pid", None)

        dedup_key = (proto, ip, port, pid)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)

        scope = _classify_binding(ip)
        if scope == "wildcard":
            wildcard_count += 1

        proc_name = _resolve_process_name(pid, pid_cache)
        service_info = _SENSITIVE_LISTENERS.get(port)
        service_label = service_info["service"] if service_info else "—"

        risk_level = "INFO"
        if scope == "wildcard" and service_info:
            risk_level = service_info["wildcard_severity"]
            findings.append({
                "title": f"{service_label} listening on all interfaces ({ip}:{port})",
                "severity": risk_level,
                "risk_score": service_info["wildcard_score"],
                "description": f"Process '{proc_name}' (PID {pid or 'N/A'}) — {service_info['reason']}",
                "affected_component": f"{ip}:{port} ({proc_name})",
                "remediation": service_info["remediation"],
                "evidence": {
                    "protocol": proto,
                    "ip": ip,
                    "port": port,
                    "pid": pid,
                    "process": proc_name,
                    "scope": scope,
                },
            })
        elif scope == "wildcard":
            risk_level = "LOW"

        sockets.append({
            "protocol": proto,
            "ip": ip,
            "port": port,
            "scope": scope,
            "pid": pid,
            "process": proc_name,
            "service": service_label,
            "risk_level": risk_level,
        })

    sockets.sort(key=lambda s: (s["port"], s["protocol"], s["ip"]))

    return {
        "sockets": sockets,
        "total_listening": len(sockets),
        "wildcard_count": wildcard_count,
        "requires_admin": requires_admin,
        "findings": findings,
    }
