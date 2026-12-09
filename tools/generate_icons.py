# -*- coding: utf-8 -*-
"""
Generate the PNG/ICO icon set for 文件快递柜 from the same geometry as
static/favicon.svg (hand-drawn locker grid, one yellow door with a keyhole).

Usage:  pip install Pillow && python tools/generate_icons.py
Output: static/icon-512.png, icon-192.png, apple-touch-icon.png,
        favicon-32.png, favicon-16.png, favicon.ico
"""
import os

from PIL import Image, ImageDraw

STATIC = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "static")

S = 4  # supersample factor for smooth edges
W = 512 * S
img = Image.new("RGBA", (W, W), (0, 0, 0, 0))
d = ImageDraw.Draw(img)

DARK = (35, 39, 46, 255)
LIGHT = (232, 232, 230, 255)
YELLOW = (240, 180, 41, 255)
HANDLE = (35, 39, 46, 140)


def rr(box, rad, fill):
    d.rounded_rectangle([c * S for c in box], radius=rad * S, fill=fill)


rr((16, 16, 496, 496), 96, DARK)
rr((72, 72, 240, 240), 18, LIGHT)
rr((272, 72, 440, 240), 18, YELLOW)
rr((72, 272, 240, 440), 18, LIGHT)
rr((272, 272, 440, 440), 18, LIGHT)
for x in (204, 404):
    for y in (140, 340):
        rr((x, y, x + 14, y + 44), 7, HANDLE)
# keyhole on the yellow door
d.ellipse([(356 - 17) * S, (146 - 17) * S, (356 + 17) * S, (146 + 17) * S], fill=DARK)
d.polygon([(348 * S, 156 * S), (364 * S, 156 * S), (370 * S, 190 * S), (342 * S, 190 * S)], fill=DARK)

base = img.resize((512, 512), Image.LANCZOS)
base.save(os.path.join(STATIC, "icon-512.png"))
base.resize((192, 192), Image.LANCZOS).save(os.path.join(STATIC, "icon-192.png"))
base.resize((180, 180), Image.LANCZOS).save(os.path.join(STATIC, "apple-touch-icon.png"))
base.resize((32, 32), Image.LANCZOS).save(os.path.join(STATIC, "favicon-32.png"))
base.resize((16, 16), Image.LANCZOS).save(os.path.join(STATIC, "favicon-16.png"))
base.save(os.path.join(STATIC, "favicon.ico"), format="ICO", sizes=[(16, 16), (32, 32), (48, 48)])
print("icons written to", STATIC)
