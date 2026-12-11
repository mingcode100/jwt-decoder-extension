"""生成扩展图标：蓝底圆角方块 + 白色分段色带（对应 JWT 三段结构）。"""
import sys
from pathlib import Path

from PIL import Image, ImageDraw

OUT = Path(__file__).resolve().parent.parent / "icons"
OUT.mkdir(exist_ok=True)

SIZES = (16, 32, 48, 128)
SS = 8  # 超采样倍数，保证小尺寸边缘干净


def draw(size: int) -> Image.Image:
    big = size * SS
    img = Image.new("RGBA", (big, big), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)

    radius = int(big * 0.22)
    d.rounded_rectangle([0, 0, big - 1, big - 1], radius=radius, fill=(37, 99, 235, 255))

    # 三段横条：header / payload / signature，宽度递减示意被拆开
    margin = big * 0.22
    width = big - margin * 2
    gap = big * 0.09
    bar_h = (big - margin * 2 - gap * 2) / 3
    ratios = (1.0, 0.78, 0.5)
    for i, ratio in enumerate(ratios):
        top = margin + i * (bar_h + gap)
        d.rounded_rectangle(
            [margin, top, margin + width * ratio, top + bar_h],
            radius=bar_h / 2,
            fill=(255, 255, 255, 255),
        )

    return img.resize((size, size), Image.LANCZOS)


for s in SIZES:
    path = OUT / f"icon{s}.png"
    draw(s).save(path, optimize=True)
    print(path.name, path.stat().st_size, "bytes")

sys.exit(0)
