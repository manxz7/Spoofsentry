"""Generate the SpoofSentry cover banner (docs/cover-1600x900.png).

Pure-Pillow, no SVG/native deps. 16:9 to match a portfolio cover. Reproducible:
    python scripts/make_banner.py
"""
from __future__ import annotations

import math
import random
from pathlib import Path

from PIL import Image, ImageDraw, ImageFilter, ImageFont

W, H = 1600, 900
SCALE = 2
CW, CH = W * SCALE, H * SCALE

FONTS = "C:/Windows/Fonts"
def font(name, size):
    return ImageFont.truetype(f"{FONTS}/{name}", size * SCALE)

f_title   = font("segoeuib.ttf", 118)
f_tag     = font("segoeui.ttf", 38)
f_eyebrow = font("segoeuib.ttf", 22)
f_chip    = font("consolab.ttf", 26)
f_foot    = font("consola.ttf", 26)
f_live    = font("segoeuib.ttf", 20)

BG_TOP, BG_BOT = (7, 11, 22), (14, 29, 48)
CYAN, CYAN_SOFT, TEAL = (34, 211, 238), (125, 236, 252), (45, 212, 191)
WHITE, MUTED, RED = (237, 242, 247), (148, 163, 184), (248, 113, 113)

img = Image.new("RGB", (CW, CH), BG_TOP)
draw = ImageDraw.Draw(img, "RGBA")

# vertical gradient
for y in range(CH):
    t = y / CH
    draw.line([(0, y), (CW, y)], fill=tuple(int(a + (b - a) * t) for a, b in zip(BG_TOP, BG_BOT)))

# faint network grid of dots + links
random.seed(7)
step = 64 * SCALE
nodes = []
for gx in range(0, CW + step, step):
    for gy in range(0, CH + step, step):
        jx, jy = gx + random.randint(-14, 14) * SCALE, gy + random.randint(-14, 14) * SCALE
        nodes.append((jx, jy))
        draw.ellipse([jx - 2, jy - 2, jx + 2, jy + 2], fill=(90, 120, 160, 38))
for _ in range(90):
    a, b = random.choice(nodes), random.choice(nodes)
    if 0 < abs(a[0] - b[0]) < step * 1.7 and 0 < abs(a[1] - b[1]) < step * 1.7:
        draw.line([a, b], fill=(70, 110, 150, 20), width=1)

# centered cyan glow behind the shield
glow = Image.new("RGBA", (CW, CH), (0, 0, 0, 0))
cx, cy = CW // 2, int(CH * 0.30)
ImageDraw.Draw(glow).ellipse(
    [cx - 300 * SCALE, cy - 300 * SCALE, cx + 300 * SCALE, cy + 300 * SCALE], fill=(34, 211, 238, 55))
glow = glow.filter(ImageFilter.GaussianBlur(70 * SCALE))
img = Image.alpha_composite(img.convert("RGBA"), glow)
draw = ImageDraw.Draw(img, "RGBA")

# ---- shield emblem (centered) ----
S = 130 * SCALE
sx, sy = cx, cy
top, shoulder = sy - int(S * 1.15), sy - int(S * 0.75)
mid, tip = sy + int(S * 0.15), sy + int(S * 1.25)
shield = [(sx, top), (sx + S, shoulder), (sx + S, mid), (sx, tip), (sx - S, mid), (sx - S, shoulder)]
draw.polygon(shield, fill=(20, 40, 60, 180))
for w, col in ((9 * SCALE, (13, 27, 46, 255)), (5 * SCALE, CYAN)):
    draw.line(shield + [shield[0]], fill=col, width=w, joint="curve")
# radar arcs + sweep + blip
for i, rr in enumerate((S * 0.3, S * 0.55, S * 0.8)):
    draw.arc([sx - rr, sy - rr - 8 * SCALE, sx + rr, sy + rr - 8 * SCALE], 200, 430,
             fill=(CYAN_SOFT[0], CYAN_SOFT[1], CYAN_SOFT[2], 160 - i * 34), width=3 * SCALE)
ang = math.radians(35)
draw.line([(sx, sy - 8 * SCALE),
           (sx + int(S * 0.8 * math.cos(ang)), sy - 8 * SCALE - int(S * 0.8 * math.sin(ang)))],
          fill=TEAL, width=4 * SCALE)
bx, by = sx + int(S * 0.45), sy - 8 * SCALE - int(S * 0.42)
draw.ellipse([bx - 8 * SCALE, by - 8 * SCALE, bx + 8 * SCALE, by + 8 * SCALE], fill=RED)

# ---- centered text helpers ----
def center_text(d, y, text, fnt, fill):
    w = d.textlength(text, font=fnt)
    d.text(((CW - w) / 2, y), text, font=fnt, fill=fill)
    return w

def center_spaced(d, y, text, fnt, fill, ls):
    total = sum(d.textlength(c, font=fnt) + ls for c in text) - ls
    x = (CW - total) / 2
    for c in text:
        d.text((x, y), c, font=fnt, fill=fill)
        x += d.textlength(c, font=fnt) + ls

# eyebrow
center_spaced(draw, int(CH * 0.52), "NETWORK INTRUSION DETECTION SYSTEM", f_eyebrow, CYAN, 6 * SCALE)

# title (two-tone, centered)
ty = int(CH * 0.56)
tw = draw.textlength("SpoofSentry", font=f_title)
tx0 = (CW - tw) / 2
draw.text((tx0, ty), "Spoof", font=f_title, fill=WHITE)
draw.text((tx0 + draw.textlength("Spoof", font=f_title), ty), "Sentry", font=f_title, fill=CYAN)
# underline placed just below the real glyph bottom (clears the p/y descenders)
title_bottom = draw.textbbox((tx0, ty), "SpoofSentry", font=f_title)[3]
uy = title_bottom + 16 * SCALE
draw.line([(tx0, uy), (tx0 + tw, uy)], fill=(TEAL[0], TEAL[1], TEAL[2], 190), width=5 * SCALE)

# tagline
center_text(draw, uy + 26 * SCALE, "Real-time DNS Spoofing & MITM Attack Detection", f_tag, (203, 213, 225))

# chips row (centered as a group)
chips = ["ARP", "DNS", "ICMP REDIRECT", "SYN SCAN / FLOOD"]
pad, gap, ch_h = 18 * SCALE, 16 * SCALE, 48 * SCALE
widths = [draw.textlength(c, font=f_chip) + pad * 2 for c in chips]
total_w = sum(widths) + gap * (len(chips) - 1)
cxp = (CW - total_w) / 2
cyp = uy + 90 * SCALE
for c, w in zip(chips, widths):
    # dark solid pill + bright white text + cyan border = high contrast, readable
    draw.rounded_rectangle([cxp, cyp, cxp + w, cyp + ch_h], radius=11 * SCALE,
                           fill=(12, 26, 44, 255), outline=CYAN, width=2 * SCALE)
    draw.text((cxp + pad, cyp + 11 * SCALE), c, font=f_chip, fill=WHITE)
    cxp += w + gap

# footer tech stack (placed below the chip row)
center_text(draw, cyp + ch_h + 40 * SCALE, "Python   ·   Scapy   ·   Telegram   ·   Wireshark", f_foot, MUTED)

# LIVE pill (top-right)
lv = "LIVE DETECTION"
lw = draw.textlength(lv, font=f_live)
lx, ly = CW - lw - 90 * SCALE, int(CH * 0.08)
draw.rounded_rectangle([lx - 46 * SCALE, ly - 11 * SCALE, lx + lw + 18 * SCALE, ly + 34 * SCALE],
                       radius=22 * SCALE, fill=(248, 113, 113, 24), outline=(248, 113, 113, 170), width=2 * SCALE)
draw.ellipse([lx - 32 * SCALE, ly + 4 * SCALE, lx - 14 * SCALE, ly + 22 * SCALE], fill=RED)
draw.text((lx, ly), lv, font=f_live, fill=(254, 202, 202))

out = img.convert("RGB").resize((W, H), Image.LANCZOS)
dest = Path(__file__).resolve().parent.parent / "docs" / "cover-1600x900.png"
dest.parent.mkdir(exist_ok=True)
out.save(dest)
print(f"[+] Wrote {dest} ({W}x{H})")
