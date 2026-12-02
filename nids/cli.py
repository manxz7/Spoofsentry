"""Command-line entry point.

Live capture (needs Administrator / root):
    python -m nids -i "Ethernet0"
Offline analysis of a capture file (no admin needed):
    python -m nids -r samples/demo_attack.pcap --no-telegram
"""
from __future__ import annotations

import argparse
import sys
import time

from . import __version__
from .alerts import AlertManager
from .config import load_config
from .detectors import build_detectors

# Kernel-level BPF filter: only hand Python the packets we inspect.
# This keeps CPU low on busy networks.
BPF_FILTER = "arp or icmp or udp port 53 or (tcp[tcpflags] & tcp-syn != 0)"

BANNER = rf"""
  ____                   __ ____             _
 / ___| _ __   ___   ___ / _/ ___|  ___ _ __ | |_ _ __ _   _
 \___ \| '_ \ / _ \ / _ \ |_\___ \ / _ \ '_ \| __| '__| | | |   SpoofSentry  v{__version__}
  ___) | |_) | (_) | (_) |  _|__) |  __/ | | | |_| |  | |_| |   DNS Spoofing & MITM Detection
 |____/| .__/ \___/ \___/|_||____/ \___|_| |_|\__|_|   \__, |   ARP | DNS | ICMP redirect | SYN
       |_|                                             |___/
"""


def parse_args(argv=None):
    p = argparse.ArgumentParser(prog="nids", description="Real-time DNS spoofing & MITM attack detector")
    src = p.add_mutually_exclusive_group()
    src.add_argument("-i", "--iface", help="network interface to sniff (default: Scapy's default)")
    src.add_argument("-r", "--pcap", help="analyse a .pcap/.pcapng file instead of live traffic")
    p.add_argument("--no-telegram", action="store_true", help="console + log file only")
    p.add_argument("--list-ifaces", action="store_true", help="list capture interfaces and exit")
    p.add_argument("--test-telegram", action="store_true", help="send a test Telegram message and exit")
    p.add_argument("--env", help="path to .env file (default: ./.env)")
    return p.parse_args(argv)


def main(argv=None) -> int:
    args = parse_args(argv)
    cfg = load_config(args.env)

    # Imported here so --help works fast and without Npcap/libpcap issues.
    from scapy.all import conf, sniff

    if args.list_ifaces:
        conf.ifaces.show()
        return 0

    alerts = AlertManager(cfg, use_telegram=not args.no_telegram)

    if args.test_telegram:
        if not cfg.telegram_enabled:
            print("[!] TELEGRAM_BOT_TOKEN / TELEGRAM_CHAT_ID not set in .env")
            return 1
        ok = alerts.send_telegram_text("✅ <b>NIDS test message</b>\nTelegram alerting is working.")
        print("[+] Sent! Check Telegram." if ok else "[!] Failed. Check token / chat id.")
        return 0 if ok else 1

    detectors = build_detectors(cfg)
    stats = {"packets": 0}

    def on_packet(pkt):
        stats["packets"] += 1
        for det in detectors:
            try:
                for alert in det.handle(pkt):
                    alerts.raise_alert(alert)
            except Exception as exc:  # one malformed packet must never kill the sensor
                print(f"[!] {det.name} detector error: {exc!r}")

    print(BANNER)
    print(f"[*] Detectors : {', '.join(d.name for d in detectors)}")
    print(f"[*] Telegram  : {'ON' if alerts.use_telegram else 'OFF'}")
    print(f"[*] Gateway   : {cfg.gateway_ip or 'not set'} / {cfg.gateway_mac or 'learn on first sight'}")
    print(f"[*] Log file  : {cfg.log_file}")

    # Allow "-i 17" (index from --list-ifaces) as well as the full name,
    # because Windows adapter names are long and get truncated in the table.
    iface = args.iface
    if iface and iface.isdigit():
        iface = conf.ifaces.dev_from_index(int(iface))

    started = time.time()
    try:
        if args.pcap:
            print(f"[*] Reading   : {args.pcap}\n")
            sniff(offline=args.pcap, prn=on_packet, store=False)
        else:
            print(f"[*] Interface : {iface or conf.iface}  (Ctrl+C to stop)\n")
            sniff(iface=iface, filter=BPF_FILTER, prn=on_packet, store=False)
    except PermissionError:
        print("[!] Permission denied: run as Administrator (Windows) or with sudo (Linux).")
        return 1
    except KeyboardInterrupt:
        pass
    finally:
        alerts.flush()

    print(f"\n[*] Done. {stats['packets']} packets inspected, {alerts.sent_count} alerts "
          f"in {time.time() - started:.1f}s.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
