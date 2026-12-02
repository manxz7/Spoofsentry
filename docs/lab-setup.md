# Lab Setup & Validation Guide

How the NIDS was validated in an isolated VMware lab. Also a runbook you can follow
step by step. Attacks here are run **only inside a lab you own** — never on a real network.

## Topology

```
          VMware NAT network (VMnet8) — isolated from the home Wi-Fi
         ┌──────────────────────────────────────────────────────────┐
         │                                                          │
   [ Kali Linux ]  ── attacks ──►  [ Windows 10 ]                    │
   attacker                        victim + NIDS sensor + Wireshark  │
         │                                                          │
         └─────────────────── internet via NAT ─────────────────────┘
```

- **Kali Linux** — attacker (nmap, bettercap, ICMP redirect script)
- **Windows 10** — victim; runs the NIDS sensor and Wireshark
- Both VMs: **2 GB RAM** each (host has 8 GB). Close all host apps while testing.
- Metasploitable2 is not needed for this project.

> **8 GB RAM note:** two VMs at once is heavy. If it lags too much, use the
> single-VM fallback at the bottom of this file (everything inside Kali).

---

## Phase 0 — Safety first

1. In VMware, take a **Snapshot** of both VMs (`VM → Snapshot → Take Snapshot`).
   If anything breaks, roll back.
2. Keep the lab on **NAT (VMnet8)**. Do not bridge to the real network.

---

## Phase A — Network (both VMs)

Do this for **Kali AND Windows 10**:

1. `VM → Settings → Network Adapter`
2. Select **NAT: Used to share the host's IP address**
3. Tick **Connect at power on**
4. OK

### Verify connectivity
Power on both VMs, then:

| VM | Command | Note |
|---|---|---|
| Windows 10 | `ipconfig` | record **IPv4 Address** and **Default Gateway** |
| Kali | `ip a` | record `eth0` IP |
| Kali | `ip route \| grep default` | record gateway |

Both IPs should share a subnet, e.g. `192.168.174.x`.

From Kali: `ping <WIN10_IP>`
- Reply → network OK.
- No reply → Windows Firewall blocks ICMP. In a Win10 **Admin** CMD:
  ```cmd
  netsh advfirewall firewall add rule name="Lab ICMP" protocol=icmpv4:8,any dir=in action=allow
  ```

Write these down — you will reuse them:
```
WIN10_IP   = ____________
WIN10_GW   = ____________   (Default Gateway, e.g. 192.168.174.2)
KALI_IP    = ____________
```

---

## Phase B — Install the sensor on Windows 10

1. Install on Win10:
   - **Python 3.10+** (python.org) — tick *Add Python to PATH*
   - **Npcap** (npcap.com) — tick *Install Npcap in WinPcap API-compatible Mode*
   - **Wireshark** (for evidence screenshots)
2. Copy the `dns-mitm-ids` folder into the VM (drag-and-drop or a zip).
   **Do not copy `.venv`** — it is host-specific.
3. In an **Admin CMD** inside Win10:
   ```cmd
   cd C:\dns-mitm-ids
   python -m venv .venv
   .venv\Scripts\python.exe -m pip install -r requirements.txt
   copy .env.example .env
   arp -a
   ```
4. Edit `.env` (`notepad .env`). The gateway here is the **VM's** gateway, not your host's:
   ```
   TELEGRAM_BOT_TOKEN=<your token>
   TELEGRAM_CHAT_ID=<your chat id>
   GATEWAY_IP=<WIN10_GW>
   GATEWAY_MAC=<the MAC shown for WIN10_GW in `arp -a`, change - to :>
   ```
5. Find the capture interface and start the sensor:
   ```cmd
   .venv\Scripts\python.exe -m nids --list-ifaces
   .venv\Scripts\python.exe -m nids --test-telegram
   .venv\Scripts\python.exe -m nids -i <index of the VMnet8 interface>
   ```
   Leave this window running. Open Wireshark on the same interface.

---

## Phase C — Attacks (run from Kali)

For each test collect **three pieces of evidence**: the console alert, the Telegram
message, and the Wireshark packets. Save screenshots into `docs/`.

### Test 1 — SYN port scan  ✅ start here (easiest)
```bash
sudo nmap -sS -p 1-1000 <WIN10_IP>
```
- Expected alert: **TCP SYN Port Scan** (HIGH)
- Wireshark filter: `tcp.flags.syn==1 && tcp.flags.ack==0`

### Test 2 — ARP spoofing (bettercap)
```bash
sudo bettercap -iface eth0
# at the bettercap prompt:
set arp.spoof.targets <WIN10_IP>
net.probe on
arp.spoof on
```
- Expected alert: **ARP Spoofing (MITM) — CRITICAL** (gateway MAC changed)
- Wireshark filter: `arp` (Wireshark flags "duplicate use of <gateway IP>")
- Stop with `arp.spoof off` before the next test.

### Test 3 — DNS spoofing (bettercap, keep ARP spoof on)
```bash
# still in bettercap, with arp.spoof on:
set dns.spoof.domains example.com
set dns.spoof.address <KALI_IP>
dns.spoof on
```
On Win10: `nslookup example.com` or open `http://example.com` in a browser.
- Expected alerts: **DNS Spoofing / Cache Poisoning (CRITICAL)** and/or
  **Suspicious DNS Answer** (public domain → private IP)
- Wireshark filter: `dns`
- Stop with `dns.spoof off`, `arp.spoof off`, then `exit`.

### Test 4 — ICMP redirect (Scapy script)
Copy the project to Kali too (for `lab/icmp_redirect_attack.py`), or just that file.
```bash
sudo python3 lab/icmp_redirect_attack.py \
    --victim <WIN10_IP> --gateway <WIN10_GW> --attacker <KALI_IP> --target 8.8.8.8
```
- Expected alert: **ICMP Redirect (MITM)**
- Wireshark filter: `icmp.type==5`

---

## Evidence checklist (for the README / portfolio)

- [ ] Baseline: sensor running on normal traffic → **0 alerts**
- [ ] Test 1 console + Telegram + Wireshark
- [ ] Test 2 console + Telegram + Wireshark
- [ ] Test 3 console + Telegram + Wireshark
- [ ] Test 4 console + Telegram + Wireshark
- [ ] A copy of `logs/alerts.jsonl` showing the structured alerts

Put the images in `docs/` and reference them in `README.md`.

---

## Publish to GitHub (from the host, after testing)

```bash
cd "C:\Users\hilmanxz\Documents\Side project\dns-mitm-ids"
git init
git add .
git status          # CONFIRM .env is NOT listed
git commit -m "Initial release: DNS spoofing & MITM detection NIDS"
# create an empty repo named dns-mitm-ids on github.com, then:
git branch -M main
git remote add origin https://github.com/<your-username>/dns-mitm-ids.git
git push -u origin main
```

---

## Fallback — single-VM lab (if 8 GB lags too much)

Run everything inside **Kali only**. The sensor runs on Linux too.

```bash
cd ~/dns-mitm-ids
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
cp .env.example .env     # fill in Telegram
sudo .venv/bin/python -m nids -i eth0
```
In a second Kali terminal:
```bash
sudo nmap -sS -p 1-1000 127.0.0.1                                   # Test 1
sudo python3 lab/icmp_redirect_attack.py --victim <KALI_IP> \
     --gateway <KALI_GW> --attacker <KALI_IP>                       # Test 4
python3 -m nids -r samples/demo_attack.pcap                         # Tests 2 & 3 (ARP + DNS) via pcap
```
Story for the portfolio: *SYN scan and ICMP redirect validated live in a Kali VM;
ARP and DNS spoofing validated via crafted packet captures.* Honest and resource-friendly.

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `No module named nids` | You are in the wrong folder. `cd` into `dns-mitm-ids` first. |
| `python` runs the wrong Python | Use `.venv\Scripts\python.exe` (Windows) / `.venv/bin/python` (Linux). |
| No interfaces / capture error | Npcap not installed, or not in WinPcap-compatible mode. |
| No ping between VMs | Both must be NAT + Connected; allow ICMP in Windows Firewall. |
| Sensor sees only its own traffic | Expected on a switch — run the sensor on the victim host. |
| Telegram `chat not found` | Press **Start** in the bot chat; re-check `TELEGRAM_CHAT_ID`. |
```
