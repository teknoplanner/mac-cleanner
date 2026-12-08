"""Gambar ikon app (gauge storage + centang) lalu buat AppIcon.icns.

Jalankan: python3 assets/make_icon.py   (butuh Pillow, iconutil bawaan macOS)
"""
import math
import os
import shutil
import subprocess
from PIL import Image, ImageDraw, ImageFilter

HERE = os.path.dirname(os.path.abspath(__file__))
S = 1024 * 4  # digambar 4x lalu diperkecil supaya tepi halus


def lerp(a, b, t):
    return tuple(round(a[i] + (b[i] - a[i]) * t) for i in range(3))


def draw():
    img = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    # Grid ikon macOS: badan 824/1024, sudut ~ 185/1024.
    inset, size = S * 100 // 1024, S * 824 // 1024
    radius = S * 185 // 1024
    box = (inset, inset, inset + size, inset + size)

    shadow = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    ImageDraw.Draw(shadow).rounded_rectangle((box[0], box[1] + S // 64, box[2], box[3] + S // 64), radius, fill=(0, 0, 0, 90))
    img.alpha_composite(shadow.filter(ImageFilter.GaussianBlur(S // 80)))

    grad = Image.new("RGBA", (S, S))
    top, bottom = (44, 170, 138), (16, 92, 74)
    gd = ImageDraw.Draw(grad)
    for y in range(S):
        gd.line([(0, y), (S, y)], fill=lerp(top, bottom, y / S) + (255,))
    mask = Image.new("L", (S, S), 0)
    ImageDraw.Draw(mask).rounded_rectangle(box, radius, fill=255)
    img.paste(grad, (0, 0), mask)

    d = ImageDraw.Draw(img)
    c = S // 2
    r = S * 270 // 1024
    w = S * 64 // 1024
    ring = (c - r, c - r, c + r, c + r)
    # Gauge 270 derajat: jalur redup, lalu bagian terisi putih.
    track = Image.new("RGBA", (S, S), (0, 0, 0, 0))
    td = ImageDraw.Draw(track)
    td.arc(ring, 135, 405, fill=(255, 255, 255, 64), width=w)
    a = math.radians(405)
    x, y = c + (r - w / 2) * math.cos(a), c + (r - w / 2) * math.sin(a)
    td.ellipse((x - w / 2, y - w / 2, x + w / 2, y + w / 2), fill=(255, 255, 255, 64))
    img.alpha_composite(track)  # ditumpuk, bukan ditimpa, supaya tidak bolong
    d.arc(ring, 135, 330, fill=(255, 255, 255, 255), width=w)
    for ang in (135, 330):  # ujung bulat
        a = math.radians(ang)
        x, y = c + (r - w / 2) * math.cos(a), c + (r - w / 2) * math.sin(a)
        d.ellipse((x - w / 2, y - w / 2, x + w / 2, y + w / 2), fill=(255, 255, 255, 255))

    k = S / 1024
    pts = [(c - 95 * k, c + 5 * k), (c - 25 * k, c + 75 * k), (c + 105 * k, c - 70 * k)]
    cw = round(58 * k)
    d.line(pts, fill=(255, 255, 255, 255), width=cw, joint="curve")
    for x, y in (pts[0], pts[-1]):
        d.ellipse((x - cw / 2, y - cw / 2, x + cw / 2, y + cw / 2), fill=(255, 255, 255, 255))
    return img.resize((1024, 1024), Image.LANCZOS)


def main():
    icon = draw()
    icon.save(os.path.join(HERE, "icon.png"))
    iconset = os.path.join(HERE, "AppIcon.iconset")
    shutil.rmtree(iconset, ignore_errors=True)
    os.makedirs(iconset)
    for base in (16, 32, 128, 256, 512):
        icon.resize((base, base), Image.LANCZOS).save(f"{iconset}/icon_{base}x{base}.png")
        icon.resize((base * 2, base * 2), Image.LANCZOS).save(f"{iconset}/icon_{base}x{base}@2x.png")
    subprocess.run(["iconutil", "-c", "icns", iconset, "-o", os.path.join(HERE, "AppIcon.icns")], check=True)
    shutil.rmtree(iconset)


if __name__ == "__main__":
    main()
