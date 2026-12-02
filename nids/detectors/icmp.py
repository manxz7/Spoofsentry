"""ICMP Redirect detection.

ICMP type 5 ("Redirect") tells a host "use this other gateway to reach X".
Legitimately only a router should send it. An attacker can forge one so the
victim routes traffic through the attacker: a MITM technique that needs
no ARP spoofing. Legacy systems (e.g. Windows XP) honour redirects by default.

Detection: any ICMP redirect is suspicious on a modern flat LAN (HIGH).
If it comes from someone other than the configured gateway -> CRITICAL.
"""
from __future__ import annotations

from scapy.layers.inet import ICMP, IP, IPerror

from ..alerts import Alert
from ..config import Config
from .base import Detector

REDIRECT_CODES = {0: "network", 1: "host", 2: "TOS+network", 3: "TOS+host"}


class IcmpRedirectDetector(Detector):
    name = "icmp"

    def __init__(self, cfg: Config):
        self.gateway_ip = cfg.gateway_ip

    def handle(self, pkt) -> list[Alert]:
        if not (pkt.haslayer(ICMP) and pkt.haslayer(IP)) or pkt[ICMP].type != 5:
            return []
        src, victim = pkt[IP].src, pkt[IP].dst
        new_gw = pkt[ICMP].gw
        # Captured packets dissect the quoted header as IPerror; crafted ones as IP.
        inner = pkt[ICMP].payload
        target = inner.dst if isinstance(inner, (IPerror, IP)) else "?"
        from_gateway = self.gateway_ip is not None and src == self.gateway_ip
        severity = "HIGH" if (self.gateway_ip is None or from_gateway) else "CRITICAL"
        return [Alert(
            attack="ICMP Redirect (MITM)",
            severity=severity,
            summary=f"{src} told {victim} to route traffic for {target} via {new_gw}",
            details={"sender": src, "victim": victim, "redirect_for": target,
                     "new_gateway": new_gw,
                     "type": REDIRECT_CODES.get(pkt[ICMP].code, pkt[ICMP].code),
                     "sender_is_gateway": from_gateway if self.gateway_ip else "unknown (set GATEWAY_IP)"},
            key=f"icmp-redirect:{src}:{victim}:{new_gw}",
            timestamp=float(pkt.time),
        )]
