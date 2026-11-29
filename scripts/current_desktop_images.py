"""Measurements in logical points, independent of text rasterization."""

from statistics import median
from PIL import Image


def symbol_pixels(image, rect, scale):
    """Read the selected navigation glyph against the adjacent material on the same scanline."""
    x, y, w, h = rect
    box = (
        round((x + 6 * scale)),
        round(y + h / 2 - 17 * scale),
        round(x + 46 * scale),
        round(y + h / 2 + 17 * scale),
    )
    return _ink(image, box, scale, y + h / 2, bright=True)


def discovery_symbol(image, tab, scale):
    x, y, w, h = tab
    cx = x + w / 2
    box = (
        round(cx - 21 * scale),
        round(y + 5 * scale),
        round(cx + 21 * scale),
        round(y + 41 * scale),
    )
    return _ink(
        image, box, scale, y + h / 2, bright=False, symbol_y=y + h * 0.26 - box[1]
    )


def _ink(image, box, scale, center_y, *, bright, symbol_y=None):
    patch = image.convert("RGB").crop(box)
    mask = Image.new("L", patch.size)
    rgb = patch.load()
    ink = mask.load()
    for j in range(patch.height):
        background = [
            median([rgb[i, j][c] for i in (0, 1, patch.width - 2, patch.width - 1)])
            for c in range(3)
        ]
        for i in range(patch.width):
            difference = [rgb[i, j][c] - background[c] for c in range(3)]
            if sum(difference) > 75 if bright else max(map(abs, difference)) > 34:
                ink[i, j] = 255
    if symbol_y is not None:
        # A discovery tab has a glyph above two lines of text. Separate the
        # painted rows at the gap before the first caption, including disjoint
        # strokes of the same glyph.
        bands = []
        for j in range(mask.height):
            if any(ink[i, j] for i in range(mask.width)):
                if bands and j - bands[-1][-1] <= 3 * scale:
                    bands[-1].append(j)
                else:
                    bands.append([j])
        if not bands:
            raise ValueError("discovery tab has no visible glyph")
        band = min(bands, key=lambda b: abs((b[0] + b[-1]) / 2 - symbol_y))
        for j in range(mask.height):
            if j < band[0] or j > band[-1]:
                for i in range(mask.width):
                    ink[i, j] = 0
    bounds = mask.getbbox()
    if bounds is None:
        raise ValueError("selected navigation symbol has no visible ink")
    a, b, c, d = bounds
    tight = mask.crop(bounds).resize((16, 16), Image.Resampling.BOX)
    bits = "".join(
        f"{sum((tight.getpixel((i, j)) >= 96) << (15 - i) for i in range(16)):04x}"
        for j in range(16)
    )
    return {
        "width": (c - a) / scale,
        "height": (d - b) / scale,
        "centerY": ((box[1] + (b + d) / 2) - center_y) / scale,
        "mask": bits,
    }


def silhouette_distance(left, right):
    """Largest directed mean contour distance, on a 16 by 16 normalized glyph."""

    def contour(bits):
        mask = int(bits, 16)
        pixels = {(i % 16, i // 16) for i in range(256) if mask & (1 << (255 - i))}
        if not pixels:
            raise ValueError("empty glyph silhouette")
        return {
            (x, y)
            for x, y in pixels
            if any(
                (x + dx, y + dy) not in pixels
                for dx, dy in ((0, 1), (0, -1), (1, 0), (-1, 0))
            )
        }

    a, b = contour(left), contour(right)

    def directed(source, target):
        return sum(
            min((x - u) ** 2 + (y - v) ** 2 for u, v in target) ** 0.5
            for x, y in source
        ) / len(source)

    return max(directed(a, b), directed(b, a))
