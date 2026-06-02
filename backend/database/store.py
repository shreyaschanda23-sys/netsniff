"""
database/store.py
-----------------
SQLite storage layer.
- Writes every captured packet to the `packets` table.
- Writes threat alerts to the `alerts` table.
- Exposes aggregation queries for the dashboard (never returns raw packet lists
  unless the user explicitly requests them via the Packet Explorer API).
"""

import sqlite3
import threading
import time
from datetime import datetime, timedelta
from contextlib import contextmanager
from typing import Optional

DB_PATH = "netsniff.db"

# ── Schema ────────────────────────────────────────────────────────────────────

SCHEMA = """
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;

CREATE TABLE IF NOT EXISTS packets (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    seq         INTEGER,
    ts          TEXT    NOT NULL,
    protocol    TEXT,
    src_ip      TEXT,
    dst_ip      TEXT,
    src_port    INTEGER,
    dst_port    INTEGER,
    size        INTEGER DEFAULT 0,
    flags       TEXT    DEFAULT '',
    service     TEXT    DEFAULT '',
    payload     TEXT    DEFAULT '',
    ttl         INTEGER,
    tls_version TEXT,
    src_mac     TEXT,
    dst_mac     TEXT
);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    ts          TEXT    NOT NULL,
    threat_type TEXT    NOT NULL,
    severity    TEXT    NOT NULL,
    src_ip      TEXT,
    dst_ip      TEXT,
    dst_port    INTEGER,
    description TEXT,
    extra       TEXT
);

CREATE TABLE IF NOT EXISTS capture_sessions (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    started_at TEXT,
    stopped_at TEXT,
    interface  TEXT,
    bpf_filter TEXT,
    total_pkts INTEGER DEFAULT 0
);

-- Indices for common query patterns
CREATE INDEX IF NOT EXISTS idx_packets_ts       ON packets(ts);
CREATE INDEX IF NOT EXISTS idx_packets_src_ip   ON packets(src_ip);
CREATE INDEX IF NOT EXISTS idx_packets_dst_ip   ON packets(dst_ip);
CREATE INDEX IF NOT EXISTS idx_packets_protocol ON packets(protocol);
CREATE INDEX IF NOT EXISTS idx_packets_dst_port ON packets(dst_port);
CREATE INDEX IF NOT EXISTS idx_alerts_ts        ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_severity  ON alerts(severity);
"""

# ── Connection pool (one per thread via threading.local) ─────────────────────

_local = threading.local()


def _get_conn() -> sqlite3.Connection:
    if not getattr(_local, "conn", None):
        conn = sqlite3.connect(DB_PATH, check_same_thread=False)
        conn.row_factory = sqlite3.Row
        _local.conn = conn
    return _local.conn


@contextmanager
def _cursor():
    conn = _get_conn()
    cur  = conn.cursor()
    try:
        yield cur
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        cur.close()


# ── Initialisation ────────────────────────────────────────────────────────────

def init_db(db_path: str = DB_PATH) -> None:
    global DB_PATH
    DB_PATH = db_path
    conn = sqlite3.connect(db_path)
    conn.executescript(SCHEMA)
    conn.close()


# ── Write path ────────────────────────────────────────────────────────────────

# Batch writer — buffer packets and flush every N rows or T seconds
_write_buffer: list[dict] = []
_write_lock   = threading.Lock()
_BATCH_SIZE   = 50
_FLUSH_SECS   = 2.0
_last_flush   = time.monotonic()


def insert_packet(pkt: dict) -> None:
    """Buffer a packet for batch insert. Thread-safe."""
    global _last_flush
    with _write_lock:
        _write_buffer.append(pkt)
        now = time.monotonic()
        if len(_write_buffer) >= _BATCH_SIZE or (now - _last_flush) >= _FLUSH_SECS:
            _flush_buffer()
            _last_flush = now


def flush_all() -> None:
    """Force-flush the write buffer (call on shutdown)."""
    with _write_lock:
        _flush_buffer()


def _flush_buffer() -> None:
    """Internal: write buffered packets to SQLite (called with _write_lock held)."""
    global _write_buffer
    if not _write_buffer:
        return
    batch = _write_buffer
    _write_buffer = []
    sql = """
        INSERT INTO packets
            (seq, ts, protocol, src_ip, dst_ip, src_port, dst_port,
             size, flags, service, payload, ttl, tls_version, src_mac, dst_mac)
        VALUES
            (:seq, :ts, :protocol, :src_ip, :dst_ip, :src_port, :dst_port,
             :size, :flags, :service, :payload, :ttl, :tls_version, :src_mac, :dst_mac)
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.executemany(sql, [
            {k: pkt.get(k) for k in
             ("seq","ts","protocol","src_ip","dst_ip","src_port","dst_port",
              "size","flags","service","payload","ttl","tls_version","src_mac","dst_mac")}
            for pkt in batch
        ])
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[DB] flush error: {e}")


def insert_alert(alert: dict) -> None:
    """Persist a threat alert immediately (not batched)."""
    sql = """
        INSERT INTO alerts (ts, threat_type, severity, src_ip, dst_ip, dst_port, description, extra)
        VALUES (:ts, :threat_type, :severity, :src_ip, :dst_ip, :dst_port, :description, :extra)
    """
    try:
        conn = sqlite3.connect(DB_PATH)
        conn.execute(sql, {
            "ts":          alert.get("ts", datetime.utcnow().isoformat()),
            "threat_type": alert.get("threat_type", ""),
            "severity":    alert.get("severity", "low"),
            "src_ip":      alert.get("src_ip"),
            "dst_ip":      alert.get("dst_ip"),
            "dst_port":    alert.get("dst_port"),
            "description": alert.get("description", ""),
            "extra":       str(alert.get("extra", "")),
        })
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[DB] alert insert error: {e}")


# ── Dashboard aggregation queries ─────────────────────────────────────────────

def get_overview(seconds: int = 60) -> dict:
    """
    High-level counters for the dashboard header cards.
    seconds: rolling window for PPS and active IPs.
    """
    since = (datetime.utcnow() - timedelta(seconds=seconds)).isoformat()
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    total      = conn.execute("SELECT COUNT(*) FROM packets").fetchone()[0]
    total_bytes= conn.execute("SELECT COALESCE(SUM(size),0) FROM packets").fetchone()[0]
    recent_pkt = conn.execute("SELECT COUNT(*) FROM packets WHERE ts >= ?", (since,)).fetchone()[0]
    pps        = round(recent_pkt / seconds, 2)

    active_src = conn.execute(
        "SELECT COUNT(DISTINCT src_ip) FROM packets WHERE ts >= ? AND src_ip IS NOT NULL",
        (since,)
    ).fetchone()[0]

    active_dst = conn.execute(
        "SELECT COUNT(DISTINCT dst_ip) FROM packets WHERE ts >= ? AND dst_ip IS NOT NULL",
        (since,)
    ).fetchone()[0]

    alert_counts = {
        row["severity"]: row["cnt"]
        for row in conn.execute(
            "SELECT severity, COUNT(*) as cnt FROM alerts GROUP BY severity"
        ).fetchall()
    }
    conn.close()

    return {
        "total_packets":  total,
        "total_bytes":    total_bytes,
        "pps":            pps,
        "active_src_ips": active_src,
        "active_dst_ips": active_dst,
        "alert_counts":   alert_counts,
        "window_secs":    seconds,
    }


def get_traffic_timeline(minutes: int = 10, bucket_secs: int = 10) -> list:
    """
    Returns packet counts bucketed by time for the timeline chart.
    Each bucket = bucket_secs seconds wide.
    """
    since  = (datetime.utcnow() - timedelta(minutes=minutes)).isoformat()
    conn   = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    # SQLite strftime truncates to the bucket
    sql = f"""
        SELECT
            strftime('%Y-%m-%dT%H:%M:', ts) ||
            printf('%02d', (CAST(strftime('%S', ts) AS INTEGER) / {bucket_secs}) * {bucket_secs})
            AS bucket,
            COUNT(*) AS count,
            COALESCE(SUM(size), 0) AS bytes
        FROM packets
        WHERE ts >= ?
        GROUP BY bucket
        ORDER BY bucket
    """
    rows = conn.execute(sql, (since,)).fetchall()
    conn.close()
    return [{"time": r["bucket"], "packets": r["count"], "bytes": r["bytes"]} for r in rows]


def get_protocol_distribution(minutes: int = 10) -> list:
    """Protocol breakdown for the pie/donut chart."""
    since = (datetime.utcnow() - timedelta(minutes=minutes)).isoformat()
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows  = conn.execute(
        """SELECT protocol, COUNT(*) as cnt
           FROM packets WHERE ts >= ? AND protocol IS NOT NULL
           GROUP BY protocol ORDER BY cnt DESC LIMIT 12""",
        (since,)
    ).fetchall()
    conn.close()
    return [{"protocol": r["protocol"], "count": r["cnt"]} for r in rows]


def get_top_source_ips(limit: int = 10, minutes: int = 10) -> list:
    since = (datetime.utcnow() - timedelta(minutes=minutes)).isoformat()
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows  = conn.execute(
        """SELECT src_ip, COUNT(*) as cnt FROM packets
           WHERE ts >= ? AND src_ip IS NOT NULL
           GROUP BY src_ip ORDER BY cnt DESC LIMIT ?""",
        (since, limit)
    ).fetchall()
    conn.close()
    return [{"ip": r["src_ip"], "count": r["cnt"]} for r in rows]


def get_top_destination_ips(limit: int = 10, minutes: int = 10) -> list:
    since = (datetime.utcnow() - timedelta(minutes=minutes)).isoformat()
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows  = conn.execute(
        """SELECT dst_ip, COUNT(*) as cnt FROM packets
           WHERE ts >= ? AND dst_ip IS NOT NULL
           GROUP BY dst_ip ORDER BY cnt DESC LIMIT ?""",
        (since, limit)
    ).fetchall()
    conn.close()
    return [{"ip": r["dst_ip"], "count": r["cnt"]} for r in rows]


def get_top_destination_ports(limit: int = 10, minutes: int = 10) -> list:
    since = (datetime.utcnow() - timedelta(minutes=minutes)).isoformat()
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows  = conn.execute(
        """SELECT dst_port, service, COUNT(*) as cnt FROM packets
           WHERE ts >= ? AND dst_port IS NOT NULL
           GROUP BY dst_port ORDER BY cnt DESC LIMIT ?""",
        (since, limit)
    ).fetchall()
    conn.close()
    return [{"port": r["dst_port"], "service": r["service"] or "", "count": r["cnt"]} for r in rows]


# ── Alerts read ───────────────────────────────────────────────────────────────

def get_alerts(limit: int = 50, severity: Optional[str] = None,
               threat_type: Optional[str] = None) -> list:
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    sql   = "SELECT * FROM alerts WHERE 1=1"
    args  = []
    if severity:
        sql += " AND severity = ?"; args.append(severity)
    if threat_type:
        sql += " AND threat_type = ?"; args.append(threat_type)
    sql  += " ORDER BY ts DESC LIMIT ?"
    args.append(limit)
    rows  = conn.execute(sql, args).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_threat_score() -> int:
    """
    Simple 0-100 score based on recent alert severity counts.
    high=10pts, medium=3pts, low=1pt — capped at 100.
    """
    since = (datetime.utcnow() - timedelta(minutes=30)).isoformat()
    conn  = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    rows  = conn.execute(
        "SELECT severity, COUNT(*) as cnt FROM alerts WHERE ts >= ? GROUP BY severity",
        (since,)
    ).fetchall()
    conn.close()
    weights = {"high": 10, "medium": 3, "low": 1}
    score   = sum(weights.get(r["severity"], 0) * r["cnt"] for r in rows)
    return min(score, 100)


# ── Packet Explorer (paginated, filtered) ─────────────────────────────────────

def search_packets(
    src_ip:   Optional[str] = None,
    dst_ip:   Optional[str] = None,
    protocol: Optional[str] = None,
    src_port: Optional[int] = None,
    dst_port: Optional[int] = None,
    ts_from:  Optional[str] = None,
    ts_to:    Optional[str] = None,
    search:   Optional[str] = None,
    page:     int = 1,
    per_page: int = 100,
) -> dict:
    """
    Server-side paginated packet search.
    Returns {packets, total, page, per_page, pages}.
    """
    per_page = min(max(per_page, 10), 500)
    page     = max(page, 1)
    offset   = (page - 1) * per_page

    where, args = [], []

    if src_ip:    where.append("src_ip = ?");    args.append(src_ip)
    if dst_ip:    where.append("dst_ip = ?");    args.append(dst_ip)
    if protocol:  where.append("protocol = ?");  args.append(protocol)
    if src_port:  where.append("src_port = ?");  args.append(src_port)
    if dst_port:  where.append("dst_port = ?");  args.append(dst_port)
    if ts_from:   where.append("ts >= ?");       args.append(ts_from)
    if ts_to:     where.append("ts <= ?");       args.append(ts_to)
    if search:
        where.append("(src_ip LIKE ? OR dst_ip LIKE ? OR payload LIKE ? OR service LIKE ?)")
        args.extend([f"%{search}%"] * 4)

    clause = ("WHERE " + " AND ".join(where)) if where else ""

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    total = conn.execute(
        f"SELECT COUNT(*) FROM packets {clause}", args
    ).fetchone()[0]

    rows = conn.execute(
        f"SELECT * FROM packets {clause} ORDER BY id DESC LIMIT ? OFFSET ?",
        args + [per_page, offset]
    ).fetchall()
    conn.close()

    return {
        "packets":  [dict(r) for r in rows],
        "total":    total,
        "page":     page,
        "per_page": per_page,
        "pages":    max(1, (total + per_page - 1) // per_page),
    }


def export_csv(filters: dict) -> str:
    """Export filtered packets as a CSV string."""
    result = search_packets(**filters, per_page=5000, page=1)
    pkts   = result["packets"]
    if not pkts:
        return "id,seq,ts,protocol,src_ip,dst_ip,src_port,dst_port,size,flags,service,payload\n"

    keys   = ["id","seq","ts","protocol","src_ip","dst_ip","src_port","dst_port",
               "size","flags","service","payload"]
    lines  = [",".join(keys)]
    for p in pkts:
        row = [str(p.get(k) or "") for k in keys]
        row = [f'"{v}"' if "," in v or '"' in v else v for v in row]
        lines.append(",".join(row))
    return "\n".join(lines)