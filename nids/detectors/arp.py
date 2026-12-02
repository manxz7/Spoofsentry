"""ARP spoofing / ARP cache poisoning detection.

Why it matters: ARP has no authentication. An attacker sends forged ARP
replies ("192.168.1.1 is-at <attacker MAC>") so the victim sends gateway
traffic to the attacker. This is how most LAN MITM attacks start
(ettercap, bettercap arp.spoof, arpspoof), including DNS spoofing.

Detection logic:
1. Keep an IP -> MAC binding table (first seen, or pinned via GATEWAY_MAC).
2. If an ARP packet claims a known IP with a DIFFERENT MAC -> alert.
   Claiming the gateway's IP is CRITICAL (that's the classic MITM setup).
3. If the Ethernet source MAC differs from the ARP sender MAC -> forged frame.
We deliberately do NOT overwrite the trusted binding, so ongoing poisoning
keeps being detected (the AlertManager cooldown prevents spam).
"""
from __future__ import annotations

from scapy.layers.l2 import ARP, Ether

from ..alerts import Alert
from ..config import Config
from .base import Detector


class ArpSpoofDetector(Detector):
    name = "arp"

    def __init__(self, cfg: Config):
        self.gateway_ip = cfg.gateway_ip
        self.table: dict[str, str] = {}
        if cfg.gateway_ip and cfg.gateway_mac:
            self.table[cfg.gateway_ip] = cfg.gateway_mac

    def handle(self, pkt) -> list[Alert]:
        if not pkt.haslayer(ARP):
            return []
        arp = pkt[ARP]
        ip, mac = arp.psrc, arp.hwsrc.lower()
        if ip == "0.0.0.0":  # ARP probe (RFC 5227), carries no binding
            return []

        ts = float(pkt.time)
        alerts: list[Alert] = []

        if pkt.haslayer(Ether) and pkt[Ether].src.lower() != mac:
            alerts.append(Alert(
                attack="ARP Spoofing",
                severity="MEDIUM",
                summary=f"Ethernet source MAC does not match ARP sender MAC for {ip}",
                details={"claimed_ip": ip, "arp_sender_mac": mac, "ether_src_mac": pkt[Ether].src.lower()},
                key=f"arp-mismatch:{ip}:{mac}",
                timestamp=ts,
            ))

        known = self.table.get(ip)
        if known is None:
            self.table[ip] = mac
        elif known != mac:
            is_gw = ip == self.gateway_ip
            alerts.append(Alert(
                attack="ARP Spoofing (MITM)",
                severity="CRITICAL" if is_gw else "HIGH",
                summary=(f"{'GATEWAY ' if is_gw else ''}{ip} changed MAC address. "
                         f"Possible ARP cache poisoning."),
                details={"ip": ip, "trusted_mac": known, "new_mac": mac,
                         "arp_op": "reply" if arp.op == 2 else "request", "target_ip": arp.pdst},
                key=f"arp:{ip}:{mac}",
                timestamp=ts,
            ))
        return alerts
