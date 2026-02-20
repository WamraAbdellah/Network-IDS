"""
Network IDS Engine
==================
Captures live packets from the host NIC using Scapy, runs detection rules,
and stores packet summaries + alerts in MongoDB.

Detection rules:
  - PORT_SCAN   : TCP SYN-only packets
  - DOS_FLOOD   : high packet rate from a single source
  - ICMP_FLOOD  : ICMP ping flood
  - NULL_SCAN   : TCP packet with no flags (recon technique)
  - XMAS_SCAN   : TCP packet with FIN+PSH+URG flags (recon technique)
  - SSH_BRUTEFORCE : many connections to port 22 from same IP
"""

import os
import time
import logging
from collections import defaultdict
from datetime import datetime, timezone

from scapy.all import sniff, IP, TCP, UDP, ICMP
from pymongo import MongoClient
from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("ids_engine")

# ── Config ────────────────────────────────────────────────────────────────────
MONGO_URI       = os.getenv("MONGO_URI", "mongodb://admin:secret@localhost:27017/ids?authSource=admin")
CAPTURE_IFACE   = os.getenv("CAPTURE_IFACE", "eth0")
ALERT_THRESHOLD = int(os.getenv("ALERT_THRESHOLD", "100"))  # pkts/sec per src IP

# ── MongoDB ───────────────────────────────────────────────────────────────────
client      = MongoClient(MONGO_URI, serverSelectionTimeoutMS=15_000)
db          = client["ids"]
col_packets = db["packets"]
col_alerts  = db["alerts"]

# ── In-memory rate trackers  {key: [unix_timestamps]} ─────────────────────────
rate_tracker: dict[str, list[float]] = defaultdict(list)


def _rate(key: str, window_sec: float = 1.0) -> int:
    """Return how many events for <key> occurred within the last <window_sec>."""
    now = time.monotonic()
    events = [t for t in rate_tracker[key] if now - t <= window_sec]
    events.append(now)
    rate_tracker[key] = events
    return len(events)


# ── Detection rules ───────────────────────────────────────────────────────────

def rule_port_scan(pkt_doc: dict) -> dict | None:
    """TCP SYN only — classic port scan signature."""
    if pkt_doc.get("protocol") == "TCP" and pkt_doc.get("flags") == "S":
        return {
            "rule":     "PORT_SCAN",
            "severity": "medium",
            "message":  (f"TCP SYN from {pkt_doc['src_ip']}:{pkt_doc.get('sport')} "
                         f"→ {pkt_doc['dst_ip']}:{pkt_doc.get('dport')}"),
        }
    return None


def rule_null_scan(pkt_doc: dict) -> dict | None:
    """TCP packet with zero flags — used by recon tools like nmap."""
    if pkt_doc.get("protocol") == "TCP" and pkt_doc.get("flags") == "":
        return {
            "rule":     "NULL_SCAN",
            "severity": "medium",
            "message":  (f"TCP NULL scan from {pkt_doc['src_ip']} "
                         f"→ {pkt_doc['dst_ip']}:{pkt_doc.get('dport')}"),
        }
    return None


def rule_xmas_scan(pkt_doc: dict) -> dict | None:
    """FIN+PSH+URG flags set — Xmas tree scan."""
    flags = pkt_doc.get("flags", "")
    if pkt_doc.get("protocol") == "TCP" and "F" in flags and "P" in flags and "U" in flags:
        return {
            "rule":     "XMAS_SCAN",
            "severity": "medium",
            "message":  (f"TCP Xmas scan from {pkt_doc['src_ip']} "
                         f"→ {pkt_doc['dst_ip']}:{pkt_doc.get('dport')}"),
        }
    return None


def rule_dos_flood(pkt_doc: dict) -> dict | None:
    """Generic packet-rate flood from a single source."""
    src = pkt_doc["src_ip"]
    rate = _rate(f"dos_{src}")
    if rate >= ALERT_THRESHOLD:
        return {
            "rule":     "DOS_FLOOD",
            "severity": "high",
            "message":  f"DoS flood from {src} – {rate} pkt/s",
        }
    return None


def rule_icmp_flood(pkt_doc: dict) -> dict | None:
    """ICMP ping flood (> 50 pings/sec from same IP)."""
    if pkt_doc.get("protocol") != "ICMP":
        return None
    src  = pkt_doc["src_ip"]
    rate = _rate(f"icmp_{src}")
    if rate > 50:
        return {
            "rule":     "ICMP_FLOOD",
            "severity": "medium",
            "message":  f"ICMP flood from {src} – {rate} pkt/s",
        }
    return None


def rule_ssh_bruteforce(pkt_doc: dict) -> dict | None:
    """Many TCP SYNs to port 22 from the same source."""
    if pkt_doc.get("protocol") == "TCP" and pkt_doc.get("dport") == 22:
        src  = pkt_doc["src_ip"]
        rate = _rate(f"ssh_{src}", window_sec=10.0)
        if rate > 20:   # >20 SYN/10s to port 22
            return {
                "rule":     "SSH_BRUTEFORCE",
                "severity": "high",
                "message":  f"SSH brute-force from {src} – {rate} attempts/10s",
            }
    return None


RULES = [
    rule_port_scan,
    rule_null_scan,
    rule_xmas_scan,
    rule_dos_flood,
    rule_icmp_flood,
    rule_ssh_bruteforce,
]


# ── Packet handler ────────────────────────────────────────────────────────────

def process_packet(pkt):
    if not pkt.haslayer(IP):
        return

    ip  = pkt[IP]
    now = datetime.now(timezone.utc)

    pkt_doc: dict = {
        "timestamp": now,
        "src_ip":    ip.src,
        "dst_ip":    ip.dst,
        "length":    len(pkt),
        "protocol":  None,
        "sport":     None,
        "dport":     None,
        "flags":     None,
    }

    if pkt.haslayer(TCP):
        tcp = pkt[TCP]
        pkt_doc.update(
            protocol="TCP",
            sport=tcp.sport,
            dport=tcp.dport,
            flags=str(tcp.flags),
        )
    elif pkt.haslayer(UDP):
        udp = pkt[UDP]
        pkt_doc.update(protocol="UDP", sport=udp.sport, dport=udp.dport)
    elif pkt.haslayer(ICMP):
        pkt_doc["protocol"] = "ICMP"
    else:
        pkt_doc["protocol"] = "OTHER"

    col_packets.insert_one(pkt_doc)

    # Run all detection rules and store any alerts
    for rule_fn in RULES:
        try:
            result = rule_fn(pkt_doc)
            if result:
                alert = {
                    "timestamp": now,
                    "src_ip":    ip.src,
                    "dst_ip":    ip.dst,
                    **result,
                }
                col_alerts.insert_one(alert)
                log.warning("[ALERT] %-18s | %s", result["rule"], result["message"])
        except Exception as exc:
            log.error("Rule %s raised: %s", rule_fn.__name__, exc)


# ── Entry point ───────────────────────────────────────────────────────────────

def main():
    log.info("Connecting to MongoDB …")
    client.admin.command("ping")
    log.info("MongoDB connected ✓")
    log.info("Starting packet capture on interface '%s'  (DoS threshold: %d pkt/s)",
             CAPTURE_IFACE, ALERT_THRESHOLD)
    sniff(iface=CAPTURE_IFACE, prn=process_packet, store=False)


if __name__ == "__main__":
    main()
