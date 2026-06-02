"""
app.py
------
NetSniffer v3.1 — Network Monitoring & Threat Analysis Dashboard
Entry point: wires together capture engine, database, threat detector, and API.

Run:
    Linux/macOS  →  sudo python app.py
    Windows      →  Run terminal as Administrator, then: python app.py
"""

import logging
import os
import socket
import threading

from flask import Flask, send_from_directory, jsonify
from flask_cors import CORS
from flask_socketio import SocketIO

from capture.engine import CaptureEngine, SCAPY_AVAILABLE
from database import store
from threats.detector import ThreatDetector
from api.routes import bp as api_bp

# ── Silence noisy loggers ─────────────────────────────────────────────────────
for _log in ("werkzeug", "engineio", "socketio"):
    logging.getLogger(_log).setLevel(logging.ERROR)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%H:%M:%S",
)
log = logging.getLogger("netsniff")

# ── Flask ─────────────────────────────────────────────────────────────────────
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend")

app = Flask(__name__, static_folder=None)
# secret should be provided via environment variable in production
app.config["SECRET_KEY"] = os.environ.get("NETSNIFF_SECRET", "netsniff_v31_2024")

CORS(app, resources={r"/api/*": {"origins": "*"}})

socketio = SocketIO(
    app,
    cors_allowed_origins="*",
    async_mode="threading",
    logger=False,
    engineio_logger=False,
)

# ── Initialise DB ─────────────────────────────────────────────────────────────
DB_PATH = os.environ.get("NETSNIFF_DB", "netsniff.db")
store.init_db(DB_PATH)
log.info("Database initialised → %s", DB_PATH)

# ── Build pipeline: CaptureEngine → ThreatDetector → DB ──────────────────────
engine   = CaptureEngine()
detector = ThreatDetector()


def _on_alert(alert: dict) -> None:
    """Persist alert to DB and push to all connected WebSocket clients."""
    store.insert_alert(alert)
    socketio.emit("alert", alert)
    log.warning("[THREAT] %s | %s | %s", alert["severity"].upper(),
                alert["threat_type"], alert["description"])


def _on_packet(pkt: dict) -> None:
    """Write packet to DB and run threat detection. Never sent raw to frontend."""
    store.insert_packet(pkt)
    detector.analyze(pkt)


detector.on_alert = _on_alert
engine.on_packet  = _on_packet

# ── Inject engine into API blueprint ─────────────────────────────────────────
api_bp.engine = engine
app.register_blueprint(api_bp)

# ── Serve frontend ────────────────────────────────────────────────────────────
FRONTEND_DIR = os.path.join(os.path.dirname(__file__), "..", "frontend", "templates")
@app.route("/", defaults={"path": ""})
@app.route("/<path:path>")
def serve_frontend(path):
    """Serve the static SPA. Flask handles routing; JS handles page switching."""
    target = os.path.join(FRONTEND_DIR, path)
    if path and os.path.isfile(target):
        return send_from_directory(FRONTEND_DIR, path)
    return send_from_directory(FRONTEND_DIR, "index.html")


# ── WebSocket events ──────────────────────────────────────────────────────────

@socketio.on("connect")
def ws_connect():
    from flask_socketio import emit
    emit("status", {
        "running":    engine.running,
        "scapy":      SCAPY_AVAILABLE,
        "db":         DB_PATH,
        "hostname":   socket.gethostname(),
    })


@socketio.on("request_stats")
def ws_request_stats():
    """Client pings every few seconds to get a lightweight stats push."""
    from flask_socketio import emit
    emit("stats_update", {
        "total_captured": engine.total_captured,
        "running":        engine.running,
        "overview":       store.get_overview(seconds=60),
    })


@socketio.on("disconnect")
def ws_disconnect():
    pass


# ── Background stats broadcaster (every 5 s) ─────────────────────────────────

def _broadcast_stats():
    """Push lightweight stats to all connected clients every 5 seconds."""
    while True:
        threading.Event().wait(5)
        try:
            socketio.emit("stats_update", {
                "total_captured": engine.total_captured,
                "running":        engine.running,
                "overview":       store.get_overview(seconds=60),
                "threat_score":   store.get_threat_score(),
            })
        except Exception:
            pass


threading.Thread(target=_broadcast_stats, daemon=True, name="StatsBroadcaster").start()

# ── Startup banner ────────────────────────────────────────────────────────────

BANNER = """
══════════════════════════════════════════════════════════════
  NetSniffer v3.1 — Network Monitoring & Threat Analysis
══════════════════════════════════════════════════════════════
  Dashboard    →  http://localhost:5000
  Explorer     →  http://localhost:5000/explorer
  Database     →  {db}
  Scapy        →  {scapy}

  API Endpoints (all under /api)
    GET  /api/dashboard/all       Full dashboard data
    GET  /api/dashboard/overview  KPI header cards
    GET  /api/dashboard/timeline  Traffic timeline chart
    GET  /api/dashboard/protocols Protocol distribution
    GET  /api/dashboard/top-sources
    GET  /api/dashboard/top-destinations
    GET  /api/dashboard/top-ports
    GET  /api/alerts              Threat alerts list
    GET  /api/alerts/score        Threat score (0-100)
    GET  /api/packets             Paginated packet explorer
    GET  /api/packets/export      CSV export (filtered)
    POST /api/capture/start       Begin capture
    POST /api/capture/stop        Stop capture
    POST /api/capture/clear       Wipe database
    GET  /api/capture/status      Running state
    GET  /api/interfaces          List NICs
    GET  /api/version             Version info

  ⚠  Requires elevated privileges for packet capture
     Linux/macOS → sudo python app.py
     Windows     → Run as Administrator
══════════════════════════════════════════════════════════════
"""


if __name__ == "__main__":
    ok  = "✓  available"
    no  = "✗  NOT FOUND — pip install scapy"
    print(BANNER.format(
        db=DB_PATH,
        scapy=ok if SCAPY_AVAILABLE else no,
    ))
    socketio.run(
        app,
        host="0.0.0.0",
        port=5000,
        debug=False,
        allow_unsafe_werkzeug=True,
        log_output=False,
    )