"""
capture/engine.py
-----------------
Packet capture engine using Scapy.
Parses packets into dicts and hands them to registered callbacks.
Does NOT stream to frontend — all data goes to the database layer.
"""

import threading
import time
import binascii
from datetime import datetime

try:
    from scapy.all import sniff, IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw, Ether
    try:
        from scapy.layers.http import HTTPRequest, HTTPResponse
        HTTP_AVAILABLE = True
    except Exception:
        HTTP_AVAILABLE = False
    try:
        from scapy.contrib.igmp import IGMP as IGMP_LAYER
        IGMP_AVAILABLE = True
    except Exception:
        IGMP_AVAILABLE = False
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False
    HTTP_AVAILABLE = False
    IGMP_AVAILABLE = False

# ── Protocol number → name ────────────────────────────────────────────────────
PROTO_NUM = {
    1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP",
    41: "IPv6", 47: "GRE", 50: "ESP", 58: "ICMPv6",
    89: "OSPF", 132: "SCTP",
}

# ── Well-known port → service ─────────────────────────────────────────────────
WELL_KNOWN_PORTS = {
    20: "FTP-DATA", 21: "FTP", 22: "SSH", 23: "TELNET", 25: "SMTP",
    53: "DNS", 67: "DHCP", 68: "DHCP", 80: "HTTP", 110: "POP3",
    123: "NTP", 137: "NetBIOS", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS",
    514: "Syslog", 636: "LDAPS", 993: "IMAPS", 995: "POP3S",
    1433: "MSSQL", 3306: "MySQL", 3389: "RDP", 5353: "mDNS",
    5432: "PostgreSQL", 5900: "VNC", 6379: "Redis",
    8080: "HTTP-ALT", 8443: "HTTPS-ALT", 27017: "MongoDB",
}

# ── TLS detection constants ───────────────────────────────────────────────────
TLS_VERSIONS = {
    b'\x03\x01': "TLSv1.0", b'\x03\x02': "TLSv1.1",
    b'\x03\x03': "TLSv1.2", b'\x03\x04': "TLSv1.3",
}

# ── IGMP type names ───────────────────────────────────────────────────────────
IGMP_TYPES = {
    0x11: "Membership Query", 0x16: "Membership Report v2",
    0x17: "Leave Group",      0x22: "Membership Report v3",
}


def _parse_tcp_flags(flags_obj) -> str:
    """Reliably convert Scapy FlagValue to a string like 'SA', 'S', 'PA'."""
    if flags_obj is None:
        return ""
    try:
        v = int(flags_obj)
        bits = ""
        for ch, mask in [('F',0x001),('S',0x002),('R',0x004),('P',0x008),
                          ('A',0x010),('U',0x020),('E',0x040),('C',0x080)]:
            if v & mask:
                bits += ch
        return bits
    except Exception:
        return str(flags_obj)


def _detect_tls(raw: bytes) -> str | None:
    """Return TLS version string if raw bytes look like a TLS record."""
    if len(raw) < 5:
        return None
    if raw[0] not in (0x15, 0x16, 0x17):
        return None
    return TLS_VERSIONS.get(raw[1:3])


def parse_packet(pkt) -> dict:
    """
    Convert a Scapy packet into a flat dict ready for database insertion.
    Returns None if the packet is not parseable.
    """
    info = {
        "ts":          datetime.utcnow().isoformat(),
        "size":        len(pkt),
        "protocol":    "Unknown",
        "src_ip":      None,
        "dst_ip":      None,
        "src_port":    None,
        "dst_port":    None,
        "flags":       "",
        "service":     "",
        "payload":     "",
        "ttl":         None,
        "src_mac":     None,
        "dst_mac":     None,
        "tls_version": None,
    }

    if not SCAPY_AVAILABLE:
        return info

    # Ethernet
    if Ether in pkt:
        info["src_mac"] = pkt[Ether].src
        info["dst_mac"] = pkt[Ether].dst

    # ARP — early return
    if ARP in pkt:
        a = pkt[ARP]
        info.update(protocol="ARP", src_ip=a.psrc, dst_ip=a.pdst,
                    payload=f"ARP {'Request' if a.op==1 else 'Reply'}: {a.psrc}→{a.pdst}")
        return info

    # IPv6
    if IPv6 in pkt:
        ip6 = pkt[IPv6]
        info.update(src_ip=ip6.src, dst_ip=ip6.dst,
                    ttl=ip6.hlim, protocol="IPv6")

    # IPv4
    if IP in pkt:
        ip = pkt[IP]
        info.update(src_ip=ip.src, dst_ip=ip.dst, ttl=ip.ttl,
                    protocol=PROTO_NUM.get(ip.proto, f"IP-{ip.proto}"))

        # IGMP via raw bytes (proto 2)
        if ip.proto == 2:
            info["protocol"] = "IGMP"
            try:
                raw = bytes(ip.payload)
                if len(raw) >= 8:
                    t    = raw[0]
                    gaddr = ".".join(str(b) for b in raw[4:8])
                    info["payload"] = f"IGMP {IGMP_TYPES.get(t, f'Type {t:#x}')}: {gaddr}"
            except Exception:
                info["payload"] = "IGMP Packet"
            return info

    # ICMP
    if ICMP in pkt:
        icmp = pkt[ICMP]
        t = {0:"Echo Reply", 3:"Dest Unreachable", 8:"Echo Request",
             11:"Time Exceeded", 5:"Redirect"}
        info.update(protocol="ICMP",
                    payload=f"ICMP {t.get(icmp.type, f'Type {icmp.type}')}")

    # TCP
    if TCP in pkt:
        tcp = pkt[TCP]
        flags = _parse_tcp_flags(tcp.flags)
        svc   = WELL_KNOWN_PORTS.get(tcp.dport) or WELL_KNOWN_PORTS.get(tcp.sport, "")
        info.update(src_port=tcp.sport, dst_port=tcp.dport,
                    flags=flags, service=svc)
        # Protocol refinement by port
        if   tcp.dport in (443, 8443) or tcp.sport in (443, 8443): info["protocol"] = "HTTPS"
        elif tcp.dport == 80  or tcp.sport == 80:  info["protocol"] = "HTTP"
        elif tcp.dport == 22  or tcp.sport == 22:  info["protocol"] = "SSH"
        elif tcp.dport == 53  or tcp.sport == 53:  info["protocol"] = "DNS"
        else:                                        info["protocol"] = "TCP"

        # TLS detection
        if Raw in pkt:
            tls = _detect_tls(bytes(pkt[Raw]))
            if tls:
                info["protocol"] = tls
                info["tls_version"] = tls

    # UDP
    if UDP in pkt:
        udp = pkt[UDP]
        svc = WELL_KNOWN_PORTS.get(udp.dport) or WELL_KNOWN_PORTS.get(udp.sport, "")
        info.update(src_port=udp.sport, dst_port=udp.dport, service=svc)
        if   udp.dport == 53   or udp.sport == 53:   info["protocol"] = "DNS"
        elif udp.dport == 5353 or udp.sport == 5353: info["protocol"] = "mDNS"
        elif udp.dport in (67, 68):                  info["protocol"] = "DHCP"
        elif udp.dport == 123:                       info["protocol"] = "NTP"
        else:                                         info["protocol"] = "UDP"

    # DNS
    if DNS in pkt:
        dns    = pkt[DNS]
        prefix = "mDNS" if (info.get("dst_port") == 5353 or info.get("src_port") == 5353) else "DNS"
        info["protocol"] = prefix
        try:
            if dns.qr == 0 and dns.qdcount > 0 and dns.qd:
                qname = dns.qd.qname
                if isinstance(qname, bytes):
                    qname = qname.decode("utf-8", errors="replace")
                info["payload"] = f"{prefix} Query: {qname}"
            else:
                info["payload"] = f"{prefix} Response ({dns.ancount} answers)"
        except Exception:
            info["payload"] = f"{prefix} Packet"

    # HTTP
    if HTTP_AVAILABLE:
        try:
            if HTTPRequest in pkt:
                req = pkt[HTTPRequest]
                info["protocol"] = "HTTP"
                m = req.Method.decode() if req.Method else "?"
                p = req.Path.decode()   if req.Path   else "/"
                h = req.Host.decode()   if req.Host   else ""
                info["payload"] = f"{m} {h}{p}"
            elif HTTPResponse in pkt:
                info["protocol"] = "HTTP"
                code = pkt[HTTPResponse].Status_Code.decode() if pkt[HTTPResponse].Status_Code else "?"
                info["payload"] = f"HTTP {code}"
        except Exception:
            pass

    # Raw payload fallback
    if not info["payload"] and Raw in pkt and not info.get("tls_version"):
        raw = bytes(pkt[Raw])[:64]
        try:
            decoded = raw.decode("utf-8", errors="replace").strip()
            if decoded and any(c.isprintable() and not c.isspace() for c in decoded):
                info["payload"] = decoded[:120]
            else:
                info["payload"] = binascii.hexlify(raw[:32]).decode()
        except Exception:
            pass

    return info


class CaptureEngine:
    """
    Manages Scapy sniff() in a background thread.
    Parsed packets are handed to on_packet callback (→ database writer).
    Nothing is sent directly to the frontend.
    """

    def __init__(self):
        self.running  = False
        self._thread  = None
        self.on_packet = None          # callable(dict) set by app layer
        self._lock    = threading.Lock()
        self._counter = 0

    @property
    def total_captured(self) -> int:
        return self._counter

    def start(self, interface=None, bpf_filter=""):
        if self.running:
            return
        self.running = True

        def _sniff():
            kwargs = dict(prn=self._handle, store=False,
                          stop_filter=lambda _: not self.running)
            if interface:
                kwargs["iface"] = interface
            if bpf_filter:
                kwargs["filter"] = bpf_filter
            sniff(**kwargs)

        self._thread = threading.Thread(target=_sniff, daemon=True, name="CaptureThread")
        self._thread.start()

    def stop(self):
        self.running = False

    def _handle(self, pkt):
        if not self.running:
            return
        parsed = parse_packet(pkt)
        with self._lock:
            self._counter += 1
            parsed["seq"] = self._counter
        if self.on_packet:
            self.on_packet(parsed)