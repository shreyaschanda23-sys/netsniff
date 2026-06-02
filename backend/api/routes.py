"""
api/routes.py
-------------
All Flask REST routes.
Dashboard endpoints return aggregated data only.
Packet Explorer endpoints are paginated and filter-driven.
"""

import csv
import io
from datetime import datetime
from flask import Blueprint, jsonify, request, Response

from database import store

bp = Blueprint("api", __name__, url_prefix="/api")


# ── Helpers ───────────────────────────────────────────────────────────────────

def _int(val, default=10, lo=1, hi=10000):
    try:
        return max(lo, min(int(val), hi))
    except (TypeError, ValueError):
        return default


def _ok(data: dict):
    return jsonify({"ok": True, **data})


def _err(msg: str, code: int = 400):
    return jsonify({"ok": False, "msg": msg}), code


# ═══════════════════════════════════════════════════════════════════════════════
#  DASHBOARD
# ═══════════════════════════════════════════════════════════════════════════════

@bp.route("/dashboard/overview")
def dashboard_overview():
    """
    Header KPI cards.
    ?window=60   rolling window in seconds (default 60)
    """
    window = _int(request.args.get("window", 60), default=60, lo=10, hi=3600)
    return _ok(store.get_overview(seconds=window))


@bp.route("/dashboard/timeline")
def dashboard_timeline():
    """
    Traffic timeline for the line chart.
    ?minutes=10  how far back (default 10)
    ?bucket=10   bucket size in seconds (default 10)
    """
    minutes = _int(request.args.get("minutes", 10), default=10, lo=1, hi=1440)
    bucket  = _int(request.args.get("bucket", 10),  default=10, lo=1, hi=300)
    return _ok({"timeline": store.get_traffic_timeline(minutes=minutes,
                                                        bucket_secs=bucket)})


@bp.route("/dashboard/protocols")
def dashboard_protocols():
    """Protocol distribution for the donut chart. ?minutes=10"""
    minutes = _int(request.args.get("minutes", 10), default=10, lo=1, hi=1440)
    return _ok({"protocols": store.get_protocol_distribution(minutes=minutes)})


@bp.route("/dashboard/top-sources")
def dashboard_top_sources():
    """Top source IPs. ?limit=10 ?minutes=10"""
    limit   = _int(request.args.get("limit", 10),   default=10, lo=1, hi=50)
    minutes = _int(request.args.get("minutes", 10), default=10, lo=1, hi=1440)
    return _ok({"ips": store.get_top_source_ips(limit=limit, minutes=minutes)})


@bp.route("/dashboard/top-destinations")
def dashboard_top_destinations():
    """Top destination IPs. ?limit=10 ?minutes=10"""
    limit   = _int(request.args.get("limit", 10),   default=10, lo=1, hi=50)
    minutes = _int(request.args.get("minutes", 10), default=10, lo=1, hi=1440)
    return _ok({"ips": store.get_top_destination_ips(limit=limit, minutes=minutes)})


@bp.route("/dashboard/top-ports")
def dashboard_top_ports():
    """Top destination ports. ?limit=10 ?minutes=10"""
    limit   = _int(request.args.get("limit", 10),   default=10, lo=1, hi=50)
    minutes = _int(request.args.get("minutes", 10), default=10, lo=1, hi=1440)
    return _ok({"ports": store.get_top_destination_ports(limit=limit, minutes=minutes)})


@bp.route("/dashboard/all")
def dashboard_all():
    """
    Single endpoint that returns everything the dashboard needs in one call.
    Reduces browser round-trips.
    """
    minutes = _int(request.args.get("minutes", 10), default=10, lo=1, hi=1440)
    window  = _int(request.args.get("window", 60),  default=60, lo=10, hi=3600)
    return _ok({
        "overview":      store.get_overview(seconds=window),
        "timeline":      store.get_traffic_timeline(minutes=minutes, bucket_secs=10),
        "protocols":     store.get_protocol_distribution(minutes=minutes),
        "top_sources":   store.get_top_source_ips(limit=10, minutes=minutes),
        "top_dests":     store.get_top_destination_ips(limit=10, minutes=minutes),
        "top_ports":     store.get_top_destination_ports(limit=10, minutes=minutes),
        "threat_score":  store.get_threat_score(),
        "alerts":        store.get_alerts(limit=10),
    })


# ═══════════════════════════════════════════════════════════════════════════════
#  SECURITY / ALERTS
# ═══════════════════════════════════════════════════════════════════════════════

@bp.route("/alerts")
def alerts():
    """
    Recent threat alerts.
    ?limit=50 ?severity=high|medium|low ?type=port_scan|syn_flood|…
    """
    limit    = _int(request.args.get("limit", 50), default=50, lo=1, hi=500)
    severity = request.args.get("severity") or None
    atype    = request.args.get("type")     or None
    return _ok({
        "alerts":       store.get_alerts(limit=limit, severity=severity,
                                         threat_type=atype),
        "threat_score": store.get_threat_score(),
    })


@bp.route("/alerts/score")
def alert_score():
    """Threat score only (0-100). Lightweight poll endpoint."""
    return _ok({"threat_score": store.get_threat_score()})


# ═══════════════════════════════════════════════════════════════════════════════
#  PACKET EXPLORER  (paginated, never returns all packets)
# ═══════════════════════════════════════════════════════════════════════════════

@bp.route("/packets")
def packets():
    """
    Paginated, server-side filtered packet search.
    All params are optional; without any filter returns newest packets.

    Query params:
        src_ip      string
        dst_ip      string
        protocol    string   TCP | UDP | DNS | …
        src_port    int
        dst_port    int
        ts_from     ISO-8601 string
        ts_to       ISO-8601 string
        search      free text  (src/dst IP, payload, service)
        page        int  default 1
        per_page    int  default 100, max 500
    """
    def _maybe_int(key):
        v = request.args.get(key)
        try:
            return int(v) if v else None
        except ValueError:
            return None

    filters = {
        "src_ip":   request.args.get("src_ip")   or None,
        "dst_ip":   request.args.get("dst_ip")   or None,
        "protocol": request.args.get("protocol") or None,
        "src_port": _maybe_int("src_port"),
        "dst_port": _maybe_int("dst_port"),
        "ts_from":  request.args.get("ts_from")  or None,
        "ts_to":    request.args.get("ts_to")    or None,
        "search":   request.args.get("search")   or None,
        "page":     _int(request.args.get("page", 1),       default=1, lo=1, hi=100000),
        "per_page": _int(request.args.get("per_page", 100), default=100, lo=10, hi=500),
    }
    result = store.search_packets(**filters)
    return _ok(result)


@bp.route("/packets/export")
def packets_export():
    """
    Export filtered packets as CSV download.
    Accepts same filter params as /api/packets (ignores page/per_page).
    """
    def _maybe_int(key):
        v = request.args.get(key)
        try:
            return int(v) if v else None
        except ValueError:
            return None

    filters = {
        "src_ip":   request.args.get("src_ip")   or None,
        "dst_ip":   request.args.get("dst_ip")   or None,
        "protocol": request.args.get("protocol") or None,
        "src_port": _maybe_int("src_port"),
        "dst_port": _maybe_int("dst_port"),
        "ts_from":  request.args.get("ts_from")  or None,
        "ts_to":    request.args.get("ts_to")    or None,
        "search":   request.args.get("search")   or None,
    }
    csv_data = store.export_csv(filters)
    ts       = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    return Response(
        csv_data,
        mimetype="text/csv",
        headers={"Content-Disposition": f"attachment;filename=netsniff_{ts}.csv"},
    )


# ═══════════════════════════════════════════════════════════════════════════════
#  CAPTURE CONTROL  (injected by app.py via bp.capture_engine)
# ═══════════════════════════════════════════════════════════════════════════════

@bp.route("/capture/status")
def capture_status():
    engine = bp.engine
    return _ok({
        "running":        engine.running,
        "total_captured": engine.total_captured,
    })


@bp.route("/capture/start", methods=["POST"])
def capture_start():
    engine = bp.engine
    if engine.running:
        return _err("Capture already running")
    data   = request.get_json(silent=True) or {}
    iface  = (data.get("interface") or "").strip() or None
    bpf    = (data.get("filter")    or "").strip()
    try:
        engine.start(interface=iface, bpf_filter=bpf)
        return _ok({"msg": f"Capture started on {iface or 'all interfaces'}"
                           + (f" [BPF: {bpf}]" if bpf else "")})
    except PermissionError:
        return _err("Permission denied — run with sudo / Administrator", 403)
    except Exception as exc:
        return _err(str(exc), 500)


@bp.route("/capture/stop", methods=["POST"])
def capture_stop():
    bp.engine.stop()
    store.flush_all()
    return _ok({"msg": "Capture stopped"})


@bp.route("/capture/clear", methods=["POST"])
def capture_clear():
    """Clear the SQLite database (drops and recreates tables)."""
    bp.engine.stop()
    store.flush_all()
    # Re-initialise schema (clears all data)
    import sqlite3
    conn = sqlite3.connect(store.DB_PATH)
    conn.executescript("""
        DELETE FROM packets;
        DELETE FROM alerts;
        DELETE FROM sqlite_sequence WHERE name IN ('packets','alerts');
    """)
    conn.commit()
    conn.close()
    return _ok({"msg": "All data cleared"})


# ═══════════════════════════════════════════════════════════════════════════════
#  UTILITY
# ═══════════════════════════════════════════════════════════════════════════════

@bp.route("/interfaces")
def interfaces():
    """List available network interfaces using psutil (cross-platform, no compiler needed)."""
    import socket as _socket
    ifaces = []
    try:
        import psutil
        for name, addrs in psutil.net_if_addrs().items():
            ip = ""
            for addr in addrs:
                if addr.family == 2:   # AF_INET = IPv4
                    ip = addr.address
                    break
            ifaces.append({"name": name, "ip": ip})
    except Exception:
        ifaces = [{"name": "eth0", "ip": ""}, {"name": "lo", "ip": "127.0.0.1"}]
    return _ok({"interfaces": ifaces, "hostname": _socket.gethostname()})


@bp.route("/version")
def version():
    from capture.engine import SCAPY_AVAILABLE, HTTP_AVAILABLE, IGMP_AVAILABLE
    return _ok({
        "version":    "3.1.0",
        "scapy":      SCAPY_AVAILABLE,
        "http_layer": HTTP_AVAILABLE,
        "igmp_layer": IGMP_AVAILABLE,
    })