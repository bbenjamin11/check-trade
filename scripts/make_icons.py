#!/usr/bin/env python3
"""Génère les icônes de l'appli (PWA) dans views/static/icons/ — à relancer si le dessin change."""

from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "views" / "static" / "icons"
BLUE, WHITE = (47, 91, 234, 255), (255, 255, 255, 255)


def draw(size: int, maskable: bool) -> Image.Image:
    s = size * 4  # dessin en grand puis réduction (bords lisses)
    img = Image.new("RGBA", (s, s), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    if maskable:
        d.rectangle([0, 0, s, s], fill=BLUE)
        box = (s * 0.25, s * 0.25, s * 0.75, s * 0.75)  # zone sûre (cercle de 80 %)
    else:
        d.rounded_rectangle([0, 0, s - 1, s - 1], radius=s * 0.22, fill=BLUE)
        box = (s * 0.2, s * 0.2, s * 0.8, s * 0.8)
    x0, y0, x1, y1 = box
    w, h = x1 - x0, y1 - y0
    lw = w * 0.11
    # trois barres (hauteurs 45 %, 90 %, 65 %) + ligne de base
    for i, frac in enumerate((0.45, 0.9, 0.65)):
        cx = x0 + w * (0.2 + 0.3 * i)
        d.rounded_rectangle([cx - lw / 2, y1 - h * frac, cx + lw / 2, y1 - lw * 0.2], radius=lw / 2, fill=WHITE)
    d.rounded_rectangle([x0, y1 - lw * 0.2, x1, y1 + lw * 0.8], radius=lw / 2, fill=WHITE)
    return img.resize((size, size), Image.LANCZOS)


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    for size in (192, 512):
        draw(size, False).save(OUT / f"icon-{size}.png", optimize=True)
        draw(size, True).save(OUT / f"maskable-{size}.png", optimize=True)
    draw(180, True).convert("RGB").save(OUT / "apple-touch-icon.png", optimize=True)
    draw(32, False).save(OUT / "favicon-32.png", optimize=True)
    print("Icônes écrites dans", OUT)
