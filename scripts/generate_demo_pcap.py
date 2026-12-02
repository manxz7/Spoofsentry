"""Generate samples/demo_attack.pcap: a synthetic capture containing normal
traffic followed by each attack the NIDS detects. Lets anyone (recruiters,
reviewers, CI) reproduce detections without building the VM lab.

    python scripts/generate_demo_pcap.py
    python -m nids -r samples/demo_attack.pcap --no-telegram

Lab addresses:
    192.168.56.1    gateway / DNS server   aa:aa:aa:aa:aa:01
    192.168.56.20   victim                 bb:bb:bb:bb:bb:20
    192.168.56.66   attacker (Kali)        66:66:66:66:66:66
"""
from pathlib import Path

from scapy.all import ARP, DNS, DNSQR, DNSRR, ICMP, IP, TCP, UDP, Ether, wrpcap

GW, GW_MAC = "192.168.56.1", "aa:aa:aa:aa:aa:01"
VIC, VIC_MAC = "192.168.56.20", "bb:bb:bb:bb:bb:20"
ATK, ATK_MAC = "192.168.56.66", "66:66:66:66:66:66"
BCAST = "ff:ff:ff:ff:ff:ff"

t = 1_700_000_000.0
packets = []


def add(pkt, dt=0.05):
    global t
    t += dt
    pkt.time = t
    packets.append(pkt)


def dns_query(txid, sport, name):
    return Ether(src=VIC_MAC, dst=GW_MAC) / IP(src=VIC, dst=GW) / UDP(sport=sport, dport=53) / \
        DNS(id=txid, rd=1, qd=DNSQR(qname=name))


def dns_reply(txid, sport, name, ip, src_mac=GW_MAC):
    return Ether(src=src_mac, dst=VIC_MAC) / IP(src=GW, dst=VIC) / UDP(sport=53, dport=sport) / \
        DNS(id=txid, qr=1, aa=0, rd=1, ra=1, qd=DNSQR(qname=name),
            an=DNSRR(rrname=name, type="A", ttl=300, rdata=ip))


# --- 1. Normal traffic (baseline: should produce NO alerts) -----------------
add(Ether(src=GW_MAC, dst=VIC_MAC) / ARP(op=2, psrc=GW, hwsrc=GW_MAC, pdst=VIC, hwdst=VIC_MAC))
add(Ether(src=ATK_MAC, dst=BCAST) / ARP(op=1, psrc=ATK, hwsrc=ATK_MAC, pdst=GW))
add(dns_query(0x1111, 50001, "github.com"))
add(dns_reply(0x1111, 50001, "github.com", "140.82.112.3"))
add(Ether() / IP(src=VIC, dst="140.82.112.3") / TCP(sport=50100, dport=443, flags="S"))
add(Ether() / IP(src="140.82.112.3", dst=VIC) / TCP(sport=443, dport=50100, flags="SA"))

# --- 2. ARP spoofing: attacker claims to be the gateway ----------------------
for _ in range(3):
    add(Ether(src=ATK_MAC, dst=VIC_MAC) / ARP(op=2, psrc=GW, hwsrc=ATK_MAC, pdst=VIC, hwdst=VIC_MAC), dt=1)

# --- 3. DNS spoofing race: forged answer arrives first, real one second ------
add(dns_query(0x2222, 50002, "facebook.com"), dt=1)
add(dns_reply(0x2222, 50002, "facebook.com", ATK, src_mac=ATK_MAC), dt=0.002)   # forged
add(dns_reply(0x2222, 50002, "facebook.com", "157.240.13.35"), dt=0.030)        # real

# --- 4. ICMP redirect sent by the attacker ------------------------------------
add(Ether(src=ATK_MAC, dst=VIC_MAC) / IP(src=ATK, dst=VIC) /
    ICMP(type=5, code=1, gw=ATK) / IP(src=VIC, dst="8.8.8.8") / UDP(sport=40000, dport=53), dt=1)

# --- 5. SYN port scan (nmap -sS style) ----------------------------------------
add(Ether() / IP(src=ATK, dst=VIC) / TCP(sport=61000, dport=1, flags="S"), dt=1)
for port in range(2, 101):
    add(Ether() / IP(src=ATK, dst=VIC) / TCP(sport=61000, dport=port, flags="S"), dt=0.005)

out = Path(__file__).resolve().parent.parent / "samples" / "demo_attack.pcap"
out.parent.mkdir(exist_ok=True)
wrpcap(str(out), packets)
print(f"[+] Wrote {len(packets)} packets to {out}")
