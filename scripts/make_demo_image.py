"""Render a styled terminal screenshot of real SpoofSentry alerts (docs/demo-alerts.png).

Uses the actual alert output captured during live lab validation. Reproducible:
    python scripts/make_demo_image.py
"""
from __future__ import annotations

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

SCALE = 2
FONTS = "C:/Windows/Fonts"
mono = ImageFont.truetype(f"{FONTS}/consola.ttf", 20 * SCALE)
monob = ImageFont.truetype(f"{FONTS}/consolab.ttf", 20 * SCALE)

BG = (13, 17, 23)
BAR = (28, 33, 40)
FG = (201, 209, 217)
DIM = (125, 133, 144)
CYAN = (86, 211, 240)
WHITE = (240, 246, 252)
RED = (248, 113, 113)
ORANGE = (240, 170, 80)
GREEN = (86, 211, 150)

PAD = 32 * SCALE
LH = 30 * SCALE          # line height
TITLEBAR = 54 * SCALE

# (text, color, bold) lines. None = blank line.
banner = [
    ("  ____                   __ ____             _", CYAN, True),
    (" / ___| _ __   ___   ___ / _/ ___|  ___ _ __ | |_ _ __ _   _", CYAN, True),
    (" \\___ \\| '_ \\ / _ \\ / _ \\ |_\\___ \\ / _ \\ '_ \\| __| '__| | | |   SpoofSentry  v1.0.0", CYAN, True),
    ("  ___) | |_) | (_) | (_) |  _|__) |  __/ | | | |_| |  | |_| |   DNS Spoofing & MITM Detection", CYAN, True),
    (" |____/| .__/ \\___/ \\___/|_||____/ \\___|_| |_|\\__|_|   \\__, |", CYAN, True),
    ("       |_|                                             |___/", CYAN, True),
]

lines = [
    ("[*] Detectors : arp, dns, icmp, tcp", DIM, False),
    ("[*] Telegram  : ON", DIM, False),
    ("[*] Gateway   : 192.168.37.2 / 00:50:56:e1:12:d3", DIM, False),
    ("[*] Interface : eth0  (Ctrl+C to stop)", DIM, False),
    (None, None, False),
    ("TAG[CRITICAL] 10:59:50  ARP Spoofing (MITM): GATEWAY 192.168.37.2 changed MAC address.", RED, True),
    ("      trusted_mac   00:50:56:e1:12:d3", FG, False),
    ("      new_mac       00:0c:29:dc:a9:da   (attacker)", FG, False),
    (None, None, False),
    ("TAG[CRITICAL] 11:04:02  DNS Spoofing / Cache Poisoning: two different answers to one query", RED, True),
    ("      domain        example.com", FG, False),
    ("      first_answer  192.168.37.131    (forged - accepted by victim)", FG, False),
    ("      second_answer 104.20.23.154     (real, arrived too late)", FG, False),
    (None, None, False),
    ("TAG[MEDIUM]   11:04:02  Suspicious DNS Answer: public domain resolved to private IP", ORANGE, True),
    ("      domain        example.com  ->  192.168.37.131", FG, False),
    (None, None, False),
    ("TAG[HIGH]     10:47:38  TCP SYN Port Scan: 192.168.37.131 probed 20 ports in 5s", ORANGE, True),
    (None, None, False),
    ("[+] 4/4 attack types detected and pushed to Telegram.", GREEN, False),
]

all_lines = banner + [(None, None, False)] + lines
width = 1180 * SCALE
height = TITLEBAR + PAD * 2 + LH * len(all_lines)

img = Image.new("RGB", (width, height), BG)
d = ImageDraw.Draw(img)

# title bar + traffic lights
d.rectangle([0, 0, width, TITLEBAR], fill=BAR)
for i, col in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
    cxx = PAD + i * 26 * SCALE
    d.ellipse([cxx, TITLEBAR // 2 - 8 * SCALE, cxx + 16 * SCALE, TITLEBAR // 2 + 8 * SCALE], fill=col)
label = "SpoofSentry  —  live capture"
d.text((width // 2 - d.textlength(label, font=mono) / 2, TITLEBAR // 2 - 11 * SCALE), label, font=mono, fill=DIM)

TAGS = {"[CRITICAL]": (RED, (60, 20, 24)), "[MEDIUM]": (ORANGE, (60, 44, 20)), "[HIGH]": (ORANGE, (60, 44, 20))}

y = TITLEBAR + PAD
for text, color, bold in all_lines:
    if text is None:
        y += LH
        continue
    f = monob if bold else mono
    if text.startswith("TAG"):
        text = text[3:]
        tag = text[: text.index("]") + 1]
        fg, bgc = TAGS[tag]
        tw = d.textlength(tag, font=monob)
        d.rounded_rectangle([PAD - 4 * SCALE, y - 2 * SCALE, PAD + tw + 8 * SCALE, y + 24 * SCALE],
                            radius=5 * SCALE, fill=bgc)
        d.text((PAD + 2 * SCALE, y), tag, font=monob, fill=fg)
        d.text((PAD + tw + 16 * SCALE, y), text[len(tag):], font=monob, fill=WHITE)
    else:
        d.text((PAD, y), text, font=f, fill=color)
    y += LH

dest = Path(__file__).resolve().parent.parent / "docs" / "demo-alerts.png"
dest.parent.mkdir(exist_ok=True)
img.resize((width // SCALE, height // SCALE), Image.LANCZOS).save(dest)
print(f"[+] Wrote {dest} ({width // SCALE}x{height // SCALE})")
