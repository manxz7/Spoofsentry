"""DNS spoofing / poisoning detection.

How DNS spoofing works on a LAN: the attacker (already MITM via ARP, or just
on the same segment) sees the victim's DNS query and races the real server,
sending a forged response with the SAME transaction ID, source port and
question, pointing the domain at the attacker's IP. The client accepts the
first matching answer, so the forged one wins.

Detection logic (stateful query/response matching):
1. Every query is stored as pending, keyed by
   (client IP, client port, transaction ID, qname, qtype). Matching on all
   five avoids the false positives you get from matching on TXID alone
   (TXID is only 16 bits, so collisions are common).
2. Two responses to the SAME query with DIFFERENT answers -> CRITICAL
   (this is the race: forged answer + real answer).
3. Response from a different IP than the one queried -> HIGH.
4. Response with no matching query (unsolicited) -> MEDIUM.
5. Heuristic: a public domain resolving to a private (RFC1918) IP -> MEDIUM
   (bettercap/ettercap typically redirect to the attacker's LAN IP).
"""
from __future__ import annotations

import ipaddress

from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, UDP

from ..alerts import Alert
from ..config import Config
from .base import Detector

LOCAL_SUFFIXES = (".local", ".lan", ".home", ".internal", ".arpa", ".localdomain", ".home.arpa")


def _answers(dns) -> frozenset[str]:
    """Collect A / AAAA record values (works with Scapy 2.5 and 2.6+)."""
    an = dns.an
    if an is None:
        return frozenset()
    if isinstance(an, list):
        records = an
    else:
        records = [an.getlayer(DNSRR, i) for i in range(1, (dns.ancount or 0) + 1)]
    return frozenset(str(rr.rdata) for rr in records
                     if rr is not None and getattr(rr, "type", None) in (1, 28))


def _is_local_name(qname: str) -> bool:
    name = qname.rstrip(".").lower()
    return "." not in name or name.endswith(LOCAL_SUFFIXES)


class DnsSpoofDetector(Detector):
    name = "dns"

    def __init__(self, cfg: Config):
        self.window = cfg.dns_window
        self.pending: dict[tuple, dict] = {}
        self._first_ts: float | None = None

    def _expire(self, now: float) -> None:
        for k in [k for k, v in self.pending.items() if now - v["ts"] > self.window]:
            del self.pending[k]

    def handle(self, pkt) -> list[Alert]:
        if not (pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt.haslayer(IP) and pkt.haslayer(UDP)):
            return []
        dns, q = pkt[DNS], pkt[DNSQR]
        qname = q.qname.decode(errors="replace") if isinstance(q.qname, bytes) else str(q.qname)
        ts = float(pkt.time)
        if self._first_ts is None:
            self._first_ts = ts
        self._expire(ts)

        # ---- query: remember it
        if dns.qr == 0:
            key = (pkt[IP].src, pkt[UDP].sport, dns.id, qname, q.qtype)
            self.pending[key] = {"ts": ts, "server": pkt[IP].dst, "answers": None, "responder": None}
            return []

        # ---- response: match against the pending query
        key = (pkt[IP].dst, pkt[UDP].dport, dns.id, qname, q.qtype)
        answers = _answers(dns)
        responder = pkt[IP].src
        alerts: list[Alert] = []
        base = {"domain": qname, "client": f"{pkt[IP].dst}:{pkt[UDP].dport}", "txid": dns.id}

        entry = self.pending.get(key)
        if entry is None:
            # grace period: queries sent before the sensor started are unknown
            if ts - self._first_ts > self.window:
                alerts.append(Alert(
                    attack="DNS Spoofing",
                    severity="MEDIUM",
                    summary=f"Unsolicited DNS response for {qname} (no matching query seen)",
                    details={**base, "responder": responder, "answers": ", ".join(sorted(answers)) or "-"},
                    key=f"dns-unsolicited:{responder}:{qname}",
                    timestamp=ts,
                ))
        else:
            if responder != entry["server"]:
                alerts.append(Alert(
                    attack="DNS Spoofing",
                    severity="HIGH",
                    summary=f"DNS response for {qname} came from {responder}, but query was sent to {entry['server']}",
                    details={**base, "queried_server": entry["server"], "responder": responder},
                    key=f"dns-wrongsrc:{responder}:{qname}",
                    timestamp=ts,
                ))
            if entry["answers"] is None:
                entry["answers"], entry["responder"] = answers, responder
            elif answers != entry["answers"]:
                alerts.append(Alert(
                    attack="DNS Spoofing / Cache Poisoning",
                    severity="CRITICAL",
                    summary=f"Conflicting DNS responses for {qname}: the client received two different answers to one query",
                    details={**base,
                             "first_answer": ", ".join(sorted(entry["answers"])) or "-",
                             "second_answer": ", ".join(sorted(answers)) or "-",
                             "note": "the FIRST answer is the one the victim accepted"},
                    key=f"dns-race:{qname}:{dns.id}",
                    timestamp=ts,
                ))

        if answers and not _is_local_name(qname):
            private = sorted(a for a in answers if ipaddress.ip_address(a).is_private)
            if private:
                alerts.append(Alert(
                    attack="Suspicious DNS Answer",
                    severity="MEDIUM",
                    summary=f"Public domain {qname} resolved to private IP {', '.join(private)}",
                    details={**base, "responder": responder, "private_ips": ", ".join(private)},
                    key=f"dns-private:{qname}:{','.join(private)}",
                    timestamp=ts,
                ))
        return alerts
