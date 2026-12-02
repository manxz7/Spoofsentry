"""Unit tests: craft packets with Scapy and assert what each detector reports.
Run with:  python -m pytest -v
"""
from pathlib import Path

import pytest
from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether

from nids.alerts import Alert, AlertManager
from nids.config import Config
from nids.detectors import ArpSpoofDetector, DnsSpoofDetector, IcmpRedirectDetector, TcpAnomalyDetector


@pytest.fixture
def cfg(tmp_path):
    return Config(telegram_token=None, telegram_chat_id=None, gateway_ip="10.0.0.1", gateway_mac=None,
                  alert_cooldown=60, dns_window=5, scan_window=5, scan_port_threshold=20,
                  syn_flood_threshold=200, log_file=tmp_path / "alerts.jsonl")


def at(pkt, ts):
    pkt.time = ts
    return pkt


# ------------------------------------------------------------------ ARP
def arp_reply(ip, mac, ts):
    return at(Ether(src=mac) / ARP(op=2, psrc=ip, hwsrc=mac, pdst="10.0.0.5"), ts)


def test_arp_normal_traffic_no_alert(cfg):
    d = ArpSpoofDetector(cfg)
    assert d.handle(arp_reply("10.0.0.1", "aa:aa:aa:aa:aa:aa", 1)) == []
    assert d.handle(arp_reply("10.0.0.1", "aa:aa:aa:aa:aa:aa", 2)) == []


def test_arp_gateway_mac_change_is_critical(cfg):
    d = ArpSpoofDetector(cfg)
    d.handle(arp_reply("10.0.0.1", "aa:aa:aa:aa:aa:aa", 1))
    alerts = d.handle(arp_reply("10.0.0.1", "66:66:66:66:66:66", 2))
    assert len(alerts) == 1 and alerts[0].severity == "CRITICAL"
    assert d.table["10.0.0.1"] == "aa:aa:aa:aa:aa:aa"  # trusted binding is kept


def test_arp_ether_mismatch(cfg):
    d = ArpSpoofDetector(cfg)
    pkt = at(Ether(src="11:11:11:11:11:11") / ARP(op=2, psrc="10.0.0.9", hwsrc="22:22:22:22:22:22"), 1)
    assert [a.severity for a in d.handle(pkt)] == ["MEDIUM"]


def test_arp_probe_ignored(cfg):
    d = ArpSpoofDetector(cfg)
    assert d.handle(at(Ether(src="11:11:11:11:11:11") / ARP(op=1, psrc="0.0.0.0", hwsrc="11:11:11:11:11:11"), 1)) == []


# ------------------------------------------------------------------ DNS
def q(txid, name, ts, sport=5000):
    return at(IP(src="10.0.0.5", dst="10.0.0.1") / UDP(sport=sport, dport=53) /
              DNS(id=txid, qd=DNSQR(qname=name)), ts)


def r(txid, name, ip, ts, src="10.0.0.1", sport=5000):
    return at(IP(src=src, dst="10.0.0.5") / UDP(sport=53, dport=sport) /
              DNS(id=txid, qr=1, qd=DNSQR(qname=name), an=DNSRR(rrname=name, rdata=ip)), ts)


def test_dns_normal_no_alert(cfg):
    d = DnsSpoofDetector(cfg)
    assert d.handle(q(1, "example.com", 1)) == []
    assert d.handle(r(1, "example.com", "93.184.216.34", 1.02)) == []


def test_dns_race_conflicting_answers_is_critical(cfg):
    d = DnsSpoofDetector(cfg)
    d.handle(q(7, "bank.com", 1))
    d.handle(r(7, "bank.com", "8.8.4.4", 1.001))
    alerts = d.handle(r(7, "bank.com", "1.2.3.4", 1.03))
    assert any(a.severity == "CRITICAL" for a in alerts)


def test_dns_same_txid_different_query_no_false_positive(cfg):
    """The naive 'same TXID' approach would flag this; we must not."""
    d = DnsSpoofDetector(cfg)
    d.handle(q(9, "a.com", 1, sport=5000))
    d.handle(q(9, "b.com", 1, sport=6000))
    assert d.handle(r(9, "a.com", "1.1.1.1", 1.1, sport=5000)) == []
    assert d.handle(r(9, "b.com", "2.2.2.2", 1.1, sport=6000)) == []


def test_dns_unsolicited_after_grace_period(cfg):
    d = DnsSpoofDetector(cfg)
    d.handle(q(1, "x.com", 0))
    alerts = d.handle(r(42, "evil.com", "5.5.5.5", 20))
    assert [a.severity for a in alerts] == ["MEDIUM"]


def test_dns_wrong_responder(cfg):
    d = DnsSpoofDetector(cfg)
    d.handle(q(3, "site.com", 1))
    alerts = d.handle(r(3, "site.com", "9.9.9.9", 1.01, src="10.0.0.66"))
    assert any(a.severity == "HIGH" for a in alerts)


def test_dns_public_domain_private_ip(cfg):
    d = DnsSpoofDetector(cfg)
    d.handle(q(4, "google.com", 1))
    alerts = d.handle(r(4, "google.com", "192.168.56.66", 1.01))
    assert any(a.attack == "Suspicious DNS Answer" for a in alerts)


def test_dns_local_name_private_ip_ok(cfg):
    d = DnsSpoofDetector(cfg)
    d.handle(q(5, "printer.local", 1))
    assert d.handle(r(5, "printer.local", "192.168.1.50", 1.01)) == []


# ------------------------------------------------------------------ ICMP
def test_icmp_redirect_from_non_gateway_is_critical(cfg):
    d = IcmpRedirectDetector(cfg)
    pkt = at(IP(src="10.0.0.66", dst="10.0.0.5") / ICMP(type=5, code=1, gw="10.0.0.66") /
             IP(src="10.0.0.5", dst="8.8.8.8") / UDP(), 1)
    alerts = d.handle(pkt)
    assert alerts[0].severity == "CRITICAL" and alerts[0].details["redirect_for"] == "8.8.8.8"


def test_icmp_echo_ignored(cfg):
    assert IcmpRedirectDetector(cfg).handle(at(IP() / ICMP(type=8), 1)) == []


# ------------------------------------------------------------------ TCP
def syn(dport, ts, flags="S"):
    return at(IP(src="10.0.0.66", dst="10.0.0.5") / TCP(dport=dport, flags=flags), ts)


def test_port_scan_detected(cfg):
    d = TcpAnomalyDetector(cfg)
    alerts = [a for p in range(1, 30) for a in d.handle(syn(p, 1 + p * 0.01))]
    assert any(a.attack == "TCP SYN Port Scan" for a in alerts)


def test_slow_connections_not_a_scan(cfg):
    d = TcpAnomalyDetector(cfg)
    alerts = [a for p in range(1, 30) for a in d.handle(syn(p, p * 10))]  # 1 SYN per 10 s
    assert alerts == []


def test_synack_ignored(cfg):
    d = TcpAnomalyDetector(cfg)
    assert all(d.handle(syn(p, 1, flags="SA")) == [] for p in range(1, 50))


def test_syn_flood_detected(cfg):
    d = TcpAnomalyDetector(cfg)
    alerts = [a for i in range(250) for a in d.handle(syn(80, 1 + i * 0.001))]
    assert any(a.attack == "TCP SYN Flood" for a in alerts)


# ------------------------------------------------------------------ Alerts
def test_alert_cooldown_dedup(cfg):
    m = AlertManager(cfg, use_telegram=False)
    a = lambda ts: Alert("X", "HIGH", "s", {}, key="k", timestamp=ts)
    assert m.raise_alert(a(0)) is True
    assert m.raise_alert(a(10)) is False      # within 60 s cooldown
    assert m.raise_alert(a(100)) is True
    assert Path(cfg.log_file).read_text().count("\n") == 2


def test_telegram_message_is_html_escaped():
    msg = AlertManager.format_telegram(Alert("<b>", "HIGH", "a_b & c", {"k": "<x>"}, key="k"))
    assert "&lt;b&gt;" in msg and "&amp;" in msg and "&lt;x&gt;" in msg
