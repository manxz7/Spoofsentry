# How It Works

A deeper walkthrough of the detection engine, for readers who want to understand the
*why* behind each decision. Pairs with the [README](../README.md) and the
[lab setup guide](lab-setup.md).

## The problem

The attacks this tool detects all abuse protocols that have **no authentication**:

- **ARP** maps an IP to a MAC address. Any host can reply "that IP is me." → ARP spoofing.
- **ICMP Redirect** lets a router say "use this other gateway." Any host can forge one. → traffic hijack.
- **DNS** (over UDP) accepts the first reply with a matching transaction ID. An on-path
  attacker can race the real server. → DNS spoofing.
- **TCP** opens with a SYN. Sending many reveals a scan or floods the target. → recon / DoS.

Most LAN man-in-the-middle attacks chain these: ARP spoof to get in the middle, then DNS
spoof to redirect a victim to a malicious host. This tool watches for all of them.

## Pipeline

```
NIC (or .pcap)
   │  Npcap / libpcap
   ▼
Scapy sniff  ──  BPF filter: "arp or icmp or udp port 53 or tcp[tcpflags] & tcp-syn != 0"
   │              (filtering in the kernel keeps CPU low on busy links)
   ▼
for each packet → every Detector.handle(pkt) → list[Alert]
   │
   ▼
AlertManager
   ├── dedup by (alert.key, cooldown)      one scan = one message, not thousands
   ├── console  (colour by severity)
   ├── logs/alerts.jsonl  (one JSON object per line → SIEM-ready)
   └── Telegram  (background thread, retries, handles HTTP 429)
```

Each detector is independent and stateless across *types* — adding a new attack is just a
new class in `nids/detectors/`. They share one rule: use `pkt.time` (the packet's own
timestamp), never the wall clock. That single choice means the exact same code runs on a
live interface and on a recorded `.pcap`, which is what makes the test suite and the demo
capture possible.

## Detector by detector

### ARP (`nids/detectors/arp.py`)
Keeps an `IP → MAC` table. The gateway's MAC can be **pinned** from `.env` (trusted), or
learned on first sight. An ARP packet claiming a known IP with a *different* MAC raises an
alert — CRITICAL if it is the gateway, because impersonating the gateway is the classic
MITM setup. The trusted binding is deliberately **not** overwritten, so an ongoing poisoning
keeps alerting (the cooldown stops spam). A second check compares the Ethernet-frame source
MAC against the ARP sender field; a mismatch means a hand-crafted frame.

> Lab proof: `bettercap arp.spoof` replaced gateway MAC `00:50:56:e1:12:d3` with the
> attacker's `00:0c:29:dc:a9:da` → CRITICAL.

### DNS (`nids/detectors/dns.py`) — the core
Naive detectors compare only the DNS transaction ID. That ID is **16 bits**, so unrelated
queries collide constantly and produce false positives. Instead this detector tracks each
outstanding query by the full 5-tuple `(client IP, client port, TXID, qname, qtype)` and
matches the response back to it. Then:

- **Two different answers to one query → CRITICAL** (a race: the forged reply and the real
  reply). The first answer is the one the victim's resolver accepted.
- **Response from a server other than the one queried → HIGH.**
- **Response with no matching query (after a startup grace period) → MEDIUM** (unsolicited).
- **A public domain resolving to a private RFC1918 IP → MEDIUM** (classic redirect-to-LAN).

> Lab proof: `nslookup example.com` returned the forged `192.168.37.131` *and* the real
> `104.20.23.154`; the sensor reported the conflict as CRITICAL and flagged the private IP.
> The regression test `test_dns_same_txid_different_query_no_false_positive` locks in that
> the 5-tuple approach does not false-positive where TXID-only would.

### ICMP (`nids/detectors/icmp.py`)
Flags any ICMP type 5 (Redirect). On a modern flat LAN these should essentially never
appear. CRITICAL when the sender is not the configured gateway. The quoted inner packet is
decoded to report which destination's route is being hijacked.

### TCP (`nids/detectors/tcp.py`)
A per-source sliding window over pure SYN packets (SYN set, ACK clear — so server SYN/ACKs
are ignored). Many *distinct destination ports* → port scan. A very high SYN *count* →
SYN flood. Thresholds live in `.env`.

> Lab proof: `nmap -sS -p 1-1000` tripped both at once — a fast 1000-port scan genuinely
> looks like a flood at the packet level.

## Alerting (`nids/alerts.py`)

- **Dedup/cooldown:** an alert's `key` (e.g. `arp:192.168.37.2:<mac>`) fires at most once per
  `ALERT_COOLDOWN` seconds. A persistent attack still refreshes every cooldown so you know
  it is ongoing, without flooding the chat.
- **Non-blocking Telegram:** messages go onto a queue drained by a worker thread, with
  retries and HTTP 429 (rate-limit) handling. Capture never stalls waiting on the network —
  dropped packets would mean missed attacks.
- **SIEM-ready log:** `logs/alerts.jsonl` is one JSON object per line, ready to ship into
  Wazuh / ELK / Splunk. This is the hook for a future SIEM integration.
- **Telegram formatting is HTML-escaped**, so a domain like `a_b.com` or a `<...>` payload
  can't break or inject into the message.

## Design trade-offs & limits

- On a **switched** network the sensor only sees its own traffic plus broadcasts. Run it on
  the host you protect, or on a SPAN/mirror port.
- **Trust-on-first-use** ARP: if poisoning is already active at startup, the wrong MAC is
  learned. Pinning `GATEWAY_MAC` removes that risk.
- **DNS** is IPv4/UDP; DoH/DoT is encrypted and out of scope. A CDN that rotates answers to a
  retransmitted query could, rarely, resemble a race.
- Future work: IPv6 NDP spoofing, DHCP rogue-server detection, native Wazuh decoder, a web
  dashboard.
