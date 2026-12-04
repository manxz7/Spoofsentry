<p align="center">
  <img src="docs/cover-1600x900.png" alt="SpoofSentry — real-time DNS spoofing and MITM attack detection" width="100%">
</p>

<h1 align="center">SpoofSentry</h1>

<p align="center">
  <b>Real-time DNS spoofing &amp; man-in-the-middle attack detection for local networks</b>
  <br>
  Network Intrusion Detection System · Python · Scapy · Deep Packet Inspection · Telegram Alerting
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.10+-3776AB?logo=python&logoColor=white" alt="Python">
  <img src="https://img.shields.io/badge/Scapy-2.5+-F7B500?logo=wireshark&logoColor=white" alt="Scapy">
  <img src="https://img.shields.io/badge/Telegram-Bot_Alerts-26A5E4?logo=telegram&logoColor=white" alt="Telegram">
  <img src="https://img.shields.io/badge/Tests-19_passing-3FCF8E?logo=pytest&logoColor=white" alt="Tests">
  <img src="https://img.shields.io/badge/CI-GitHub_Actions-2088FF?logo=githubactions&logoColor=white" alt="CI">
  <img src="https://img.shields.io/badge/License-MIT-8E75B2" alt="License">
</p>

---

A lightweight, real-time **Network Intrusion Detection System (NIDS)** written in Python with Scapy.
It performs stateful deep packet inspection to detect the attacks used to get *in the middle* of a LAN
(ARP spoofing, ICMP redirects), the payoff attack (DNS spoofing), and reconnaissance (SYN scans and floods).
Alerts are pushed instantly to **Telegram** for fast incident response.

> New here? Start with **[docs/how-it-works.md](docs/how-it-works.md)** for a plain-language walkthrough of the detection engine, and **[docs/lab-setup.md](docs/lab-setup.md)** to reproduce the lab.

## Demo

Live alerts from the VMware lab — four attack types detected on real traffic and pushed to Telegram:

<p align="center">
  <img src="docs/demo-alerts.png" alt="SpoofSentry console showing live ARP, DNS and SYN-scan detections" width="90%">
</p>

### Instant Telegram alerts

Every detection is pushed to Telegram in real time for fast incident response — captured live in the lab:

<table>
  <tr>
    <td width="33%"><img src="docs/telegram-syn.png" alt="Telegram alert: TCP SYN scan and flood"></td>
    <td width="33%"><img src="docs/telegram-arp-icmp.png" alt="Telegram alert: ARP spoofing and ICMP redirect"></td>
    <td width="33%"><img src="docs/telegram-dns.png" alt="Telegram alert: DNS spoofing and cache poisoning"></td>
  </tr>
  <tr>
    <td align="center"><b>TCP SYN scan &amp; flood</b></td>
    <td align="center"><b>ARP spoofing &amp; ICMP redirect</b></td>
    <td align="center"><b>DNS spoofing / cache poisoning</b></td>
  </tr>
</table>

## What it detects

| Attack | MITRE ATT&CK | Detection technique | Severity |
|---|---|---|---|
| **ARP spoofing / cache poisoning** | T1557.002 | IP→MAC binding table; alerts when a known IP (especially the gateway) is claimed by a new MAC; Ethernet/ARP sender MAC mismatch | HIGH / CRITICAL |
| **DNS spoofing (response race)** | T1557 | Stateful query↔response matching on *(client IP, port, TXID, qname, qtype)*; two different answers to one query | CRITICAL |
| **DNS: wrong responder / unsolicited** | T1557 | Response from a server other than the one queried, or with no matching query | HIGH / MEDIUM |
| **DNS: public domain → private IP** | T1557 | Heuristic for attacker redirecting a site to a LAN host | MEDIUM |
| **ICMP Redirect** | T1557 | ICMP type 5; CRITICAL if not sent by the configured gateway | HIGH / CRITICAL |
| **TCP SYN port scan** | T1046 | Sliding window of distinct destination ports per source | HIGH |
| **TCP SYN flood** | T1498 / T1499 | Sliding window SYN rate per source | CRITICAL |

## Architecture

```
                    ┌────────────────────────── nids ──────────────────────────┐
 NIC / .pcap ──► Scapy sniff ──► BPF filter ──► ┌─ ArpSpoofDetector ─────┐       │
 (Npcap/libpcap)   (kernel-level:               ├─ DnsSpoofDetector ─────┤       │
                    arp|icmp|dns|tcp-syn)       ├─ IcmpRedirectDetector ─┼──► AlertManager
                                                └─ TcpAnomalyDetector ───┘     │   ├─ dedup / cooldown
                                                                               │   ├─ console (colour)
                                                                               │   ├─ logs/alerts.jsonl (SIEM-ready)
                                                                               │   └─ Telegram (background thread)
                    └──────────────────────────────────────────────────────────┘
```

Key design decisions:
- **Stateful DNS matching, not TXID-only.** The transaction ID is 16 bits, so naive "same ID, different IP" logic produces false positives. Matching the full 5-tuple eliminates them (see `test_dns_same_txid_different_query_no_false_positive`).
- **Kernel BPF filter** so Python only sees the ~4 packet types it inspects.
- **Packet timestamps, not wall clock.** The same detection logic runs live *and* on recorded `.pcap` files.
- **Alert deduplication** (per-key cooldown): a 1,000-port scan produces one Telegram message, not 1,000.
- **Non-blocking alerting**: Telegram I/O runs in a worker thread with 429 rate-limit handling, so capture never stalls.
- **JSON-lines log** that can be ingested by a SIEM (Wazuh, ELK, Splunk).
- **Secrets in `.env`**, never in source.

## Live validation results

Validated end to end in the VMware lab (attacker Kali `192.168.37.131`, victim + sensor
Windows 10 `192.168.37.133`, gateway `192.168.37.2`). Every attack was detected on live
traffic and pushed to Telegram. Screenshots: [docs/](docs/).

| # | Attack tool | Alert(s) raised | Severity |
|---|---|---|---|
| 1 | `nmap -sS -p 1-1000` | TCP SYN Port Scan **and** TCP SYN Flood | HIGH + CRITICAL |
| 2 | `bettercap arp.spoof` | ARP Spoofing (MITM) — trusted gateway MAC `00:50:56:e1:12:d3` replaced by attacker MAC `00:0c:29:dc:a9:da` | CRITICAL |
| 3 | `bettercap dns.spoof` | DNS Spoofing / Cache Poisoning (forged `192.168.37.131` beat the real answer `104.20.23.154`) + Suspicious DNS Answer | CRITICAL + MEDIUM |
| 4 | `bettercap` MITM / ICMP redirect | ICMP Redirect (MITM) | CRITICAL |

The DNS race detection is the key result: the sensor matched the victim's query to **two
conflicting responses** and correctly identified that the forged answer (the attacker's IP)
arrived first and was the one the victim accepted — something naive transaction-ID matching
cannot do reliably.

## Framework alignment (NIST CSF · ISO 27001)

SpoofSentry is primarily a **Detect** capability, with a **Respond** element through real-time alerting:

| Capability | NIST CSF 2.0 | ISO/IEC 27001:2022 |
|---|---|---|
| Real-time network monitoring + detectors | DETECT | A.8.16 Monitoring · A.8.20 Networks security |
| DNS spoofing / MITM detection | DETECT | A.8.21 Security of network services |
| Severity-rated Telegram alerting | RESPOND | A.5.26 Incident response · A.5.24 Incident mgmt |

Full mapping: **[docs/compliance-mapping.md](docs/compliance-mapping.md)**.
A formal **Statement of Applicability** (Word, ISO 27001:2022 format): **[docs/SpoofSentry-Statement-of-Applicability.docx](docs/SpoofSentry-Statement-of-Applicability.docx)**.

## Quick start

```bash
git clone https://github.com/<your-username>/dns-mitm-ids.git
cd dns-mitm-ids
python -m venv .venv
# Windows: .venv\Scripts\activate      Linux: source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env    # then fill in Telegram token / chat id / gateway
```

> **Windows:** install [Npcap](https://npcap.com/) (tick *"WinPcap API-compatible mode"*) so Scapy can capture.

### Try it with no lab: replay the included attack capture
```bash
python -m nids -r samples/demo_attack.pcap --no-telegram
```
The sample contains baseline traffic (0 alerts) followed by ARP spoofing, a DNS spoofing race, an ICMP redirect and a SYN scan.
Regenerate it with `python scripts/generate_demo_pcap.py`.

### Live monitoring (Administrator / root)
```bash
python -m nids --list-ifaces           # find your interface name
python -m nids --test-telegram         # verify Telegram works
python -m nids -i "Ethernet0"          # Windows
sudo .venv/bin/python -m nids -i eth0  # Linux
```

### Run the tests
```bash
pip install -r requirements-dev.txt
python -m pytest -v
```

## Lab validation

Validated in an isolated VMware lab (attacker Kali Linux, Ubuntu/Windows victim, legacy Windows XP victim) with
**bettercap** (`arp.spoof`, `dns.spoof`), a Scapy ICMP redirect script (`lab/icmp_redirect_attack.py`) and **nmap** / **hping3**,
cross-checking every detection in **Wireshark**. Full reproduction steps: [docs/lab-setup.md](docs/lab-setup.md).

## Configuration (`.env`)

| Variable | Default | Purpose |
|---|---|---|
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | — | Telegram alerting (optional) |
| `GATEWAY_IP`, `GATEWAY_MAC` | — | Pin the trusted gateway binding (recommended) |
| `ALERT_COOLDOWN` | 60 | Seconds before an identical alert can re-fire |
| `DNS_WINDOW` | 5 | Seconds a DNS query is tracked |
| `SCAN_WINDOW` / `SCAN_PORT_THRESHOLD` | 5 / 20 | Port scan sensitivity |
| `SYN_FLOOD_THRESHOLD` | 200 | SYNs per window per source |

## Limitations & future work

- **Visibility:** on a switched network the sensor only sees its own traffic plus broadcasts. Run it on the host you protect, or on a SPAN/mirror port.
- **Trust-on-first-use ARP table:** if poisoning is already active at startup, the wrong MAC is learned. Pin `GATEWAY_MAC` to avoid this. Legitimate DHCP/NIC changes can raise alerts.
- **DNS:** IPv4/UDP only; DoH/DoT is encrypted and out of scope. CDN-rotated answers to a retransmitted query could, rarely, look like a race.
- Future: IPv6 NDP spoofing, DHCP rogue-server detection, Wazuh integration, web dashboard.

## Ethics

Attack scripts in `lab/` are for use **only in an isolated lab you own**. Unauthorised interception or scanning of networks is illegal (e.g. Malaysia's Computer Crimes Act 1997).

## License

MIT
