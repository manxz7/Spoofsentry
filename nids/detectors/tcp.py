"""Abnormal TCP patterns: SYN port scans and SYN floods.

A TCP connection starts with SYN -> SYN/ACK -> ACK. A SYN scan (nmap -sS)
sends SYNs to many ports and never completes the handshake. A SYN flood
sends huge numbers of SYNs to exhaust the target's connection table.

Detection: sliding time window per source IP.
- many DISTINCT destination ports in the window  -> port scan
- very high SYN count in the window              -> SYN flood
"""
from __future__ import annotations

from collections import defaultdict, deque

from scapy.layers.inet import IP, TCP

from ..alerts import Alert
from ..config import Config
from .base import Detector

SYN, ACK = 0x02, 0x10


class TcpAnomalyDetector(Detector):
    name = "tcp"

    def __init__(self, cfg: Config):
        self.window = cfg.scan_window
        self.port_threshold = cfg.scan_port_threshold
        self.flood_threshold = cfg.syn_flood_threshold
        self.history: dict[str, deque] = defaultdict(deque)  # src -> (ts, dst, dport)

    def handle(self, pkt) -> list[Alert]:
        if not (pkt.haslayer(TCP) and pkt.haslayer(IP)):
            return []
        flags = int(pkt[TCP].flags)
        if not (flags & SYN) or (flags & ACK):  # only pure SYN (not SYN/ACK)
            return []

        src, ts = pkt[IP].src, float(pkt.time)
        dq = self.history[src]
        dq.append((ts, pkt[IP].dst, pkt[TCP].dport))
        while dq and ts - dq[0][0] > self.window:
            dq.popleft()

        alerts: list[Alert] = []
        ports = {p for _, _, p in dq}
        targets = sorted({d for _, d, _ in dq})
        if len(ports) >= self.port_threshold:
            alerts.append(Alert(
                attack="TCP SYN Port Scan",
                severity="HIGH",
                summary=f"{src} probed {len(ports)} different ports in {self.window:.0f}s",
                details={"attacker": src, "targets": ", ".join(targets[:5]),
                         "distinct_ports": len(ports),
                         "sample_ports": ", ".join(map(str, sorted(ports)[:10]))},
                key=f"scan:{src}",
                timestamp=ts,
            ))
        if len(dq) >= self.flood_threshold:
            alerts.append(Alert(
                attack="TCP SYN Flood",
                severity="CRITICAL",
                summary=f"{src} sent {len(dq)} SYN packets in {self.window:.0f}s",
                details={"attacker": src, "targets": ", ".join(targets[:5]), "syn_count": len(dq)},
                key=f"synflood:{src}",
                timestamp=ts,
            ))
        return alerts
