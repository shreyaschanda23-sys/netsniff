"""
threats/detector.py
--------------------
Stateful threat detection engine.
Runs on every parsed packet dict — no Scapy imports needed here.
Generates alerts and persists them via the database layer.
"""

import time
import threading
from collections import defaultdict, deque
from datetime import datetime
from typing import Callable, Optional

# ── Tunable thresholds ────────────────────────────────────────────────────────
PORT_SCAN_PORTS_PER_10S   = 15      # unique dst ports from one src in 10 s
SYN_FLOOD_PER_SEC         = 50      # pure SYNs from one src per second
ICMP_FLOOD_PER_SEC        = 80      # ICMP packets from one src per second
DNS_FLOOD_PER_30S         = 40      # DNS queries from one src in 30 s
ACCT_ENUM_PORTS_PER_20S   = 4       # auth-port SYNs from one src in 20 s
HONEYTOKEN_PORTS          = {4444, 9999, 12345, 31337, 54321, 65535}
AUTH_PORTS                = {22, 23, 25, 110, 143, 389, 445, 636,
                              993, 995, 1433, 3306, 3389, 5432}
ALERT_COOLDOWN_SECS       = 15      # min seconds between identical (src, type) alerts


class ThreatDetector:
    """
    Receives parsed packet dicts from CaptureEngine.
    Fires on_alert(alert_dict) whenever a threat is detected.
    """

    def __init__(self, on_alert: Optional[object] = None):
        self.on_alert = on_alert        # callback → database + in-memory store
        self._lock    = threading.Lock()

        # Sliding-window state: {src_ip: [timestamps]}  or  {src_ip: {key: ts}}
        self._syn_times:   defaultdict      = defaultdict(list)
        self._icmp_times:  defaultdict      = defaultdict(list)
        self._dns_times:   defaultdict      = defaultdict(list)
        self._port_scan:   defaultdict      = defaultdict(dict)   # {src: {port: ts}}
        self._auth_probe:  defaultdict      = defaultdict(dict)   # {src: {port: ts}}

        # Cooldown: {(src_ip, threat_type): last_fired_ts}
        self._cooldowns:   dict          = {}

    # ── Public interface ──────────────────────────────────────────────────────

    def analyze(self, pkt: dict) -> None:
        """Feed one parsed packet into the detector. Thread-safe."""
        with self._lock:
            self._run(pkt)

    # ── Internal ──────────────────────────────────────────────────────────────

    def _run(self, pkt: dict) -> None:
        src      = pkt.get("src_ip") or ""
        dst      = pkt.get("dst_ip") or ""
        proto    = pkt.get("protocol") or ""
        flags    = pkt.get("flags") or ""
        dst_port = pkt.get("dst_port")
        payload  = pkt.get("payload") or ""
        now      = time.monotonic()

        if not src:
            return

        is_syn      = "S" in flags
        is_ack      = "A" in flags
        is_pure_syn = is_syn and not is_ack

        # 1. Port Scan
        if dst_port and proto in ("TCP", "UDP", "HTTPS", "SSH",
                                   "TLSv1.2", "TLSv1.3", "HTTP"):
            self._port_scan[src] = self._prune_dict(self._port_scan[src], 10.0)
            self._port_scan[src][dst_port] = now
            n = len(self._port_scan[src])
            if n > PORT_SCAN_PORTS_PER_10S:
                self._fire(
                    src=src, dst=dst, dst_port=dst_port,
                    threat_type="port_scan",
                    severity="high",
                    description=f"Port scan: {src} hit {n} distinct ports in 10 s",
                )

        # 2. SYN Flood
        if is_pure_syn and proto in ("TCP", "HTTPS", "HTTP", "SSH",
                                      "TLSv1.2", "TLSv1.3"):
            self._syn_times[src].append(now)
            self._syn_times[src] = self._prune_list(self._syn_times[src], 1.0)
            n = len(self._syn_times[src])
            if n > SYN_FLOOD_PER_SEC:
                self._fire(
                    src=src, dst=dst, dst_port=dst_port,
                    threat_type="syn_flood",
                    severity="high",
                    description=f"SYN flood: {src} sent {n} SYN/s (no ACK)",
                )

        # 3. ICMP Flood
        if proto == "ICMP":
            self._icmp_times[src].append(now)
            self._icmp_times[src] = self._prune_list(self._icmp_times[src], 1.0)
            n = len(self._icmp_times[src])
            if n > ICMP_FLOOD_PER_SEC:
                self._fire(
                    src=src, dst=dst, dst_port=dst_port,
                    threat_type="icmp_flood",
                    severity="high",
                    description=f"ICMP flood: {src} sent {n} ICMP/s",
                )

        # 4. Suspicious DNS Activity
        if proto in ("DNS", "mDNS") and "Query" in payload:
            self._dns_times[src].append(now)
            self._dns_times[src] = self._prune_list(self._dns_times[src], 30.0)
            n = len(self._dns_times[src])
            if n > DNS_FLOOD_PER_30S:
                self._fire(
                    src=src, dst=dst, dst_port=dst_port,
                    threat_type="dns_flood",
                    severity="medium",
                    description=f"DNS flood: {src} made {n} queries in 30 s",
                )

        # 5. Account Enumeration (auth-port SYN sweep)
        if is_pure_syn and dst_port in AUTH_PORTS:
            self._auth_probe[src] = self._prune_dict(self._auth_probe[src], 20.0)
            self._auth_probe[src][dst_port] = now
            n = len(self._auth_probe[src])
            if n >= ACCT_ENUM_PORTS_PER_20S:
                ports = ",".join(str(p) for p in list(self._auth_probe[src])[:6])
                self._fire(
                    src=src, dst=dst, dst_port=dst_port,
                    threat_type="account_enum",
                    severity="high",
                    description=f"Account enum: {src} probing auth services [{ports}]",
                )

        # 6. Honeytoken access
        if dst_port in HONEYTOKEN_PORTS:
            self._fire(
                src=src, dst=dst, dst_port=dst_port,
                threat_type="honeytoken",
                severity="high",
                description=f"Honeytoken hit: {src} → {dst}:{dst_port}",
            )

        # 7. Insecure protocols
        if dst_port == 23:
            self._fire(src=src, dst=dst, dst_port=23, threat_type="insecure_telnet",
                       severity="medium", description=f"Telnet detected: {src} → {dst}:23")
        elif dst_port == 21 and is_pure_syn:
            self._fire(src=src, dst=dst, dst_port=21, threat_type="insecure_ftp",
                       severity="low", description=f"FTP detected: {src} → {dst}:21")

        # 8. HTTP credential leak
        if proto == "HTTP" and any(k in payload.upper() for k in ("USER","PASS","LOGIN","AUTH")):
            self._fire(src=src, dst=dst, dst_port=dst_port, threat_type="http_credential",
                       severity="high", description=f"Plaintext HTTP credential from {src}")

    def _fire(self, src: str, dst: str, dst_port, threat_type: str,
              severity: str, description: str) -> None:
        """Emit alert if not in cooldown window."""
        key = (src, threat_type)
        now = time.monotonic()
        if now - self._cooldowns.get(key, 0.0) < ALERT_COOLDOWN_SECS:
            return
        self._cooldowns[key] = now

        alert = {
            "ts":          datetime.utcnow().isoformat(),
            "threat_type": threat_type,
            "severity":    severity,
            "src_ip":      src,
            "dst_ip":      dst,
            "dst_port":    dst_port,
            "description": description,
            "extra":       "",
        }
        if self.on_alert:
            self.on_alert(alert)

    # ── Sliding window helpers ────────────────────────────────────────────────

    @staticmethod
    def _prune_list(lst: list, window: float) -> list:
        cutoff = time.monotonic() - window
        return [t for t in lst if t >= cutoff]

    @staticmethod
    def _prune_dict(d: dict, window: float) -> dict:
        cutoff = time.monotonic() - window
        return {k: v for k, v in d.items() if v >= cutoff}