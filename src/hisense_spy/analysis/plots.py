"""Zero-dependency Unicode Braille (U+2800..U+28FF) terminal plotting & sparklines."""

from __future__ import annotations

from typing import Callable, Sequence

# Standard 2x4 Braille dot bitmasks indexed by [row 0..3][col 0..1]
_BRAILLE_BITS: tuple[tuple[int, int], ...] = (
    (0x01, 0x08),
    (0x02, 0x10),
    (0x04, 0x20),
    (0x40, 0x80),
)

_SPARK_CHARS = " ▁▂▃▄▅▆▇█"


def _resample(values: Sequence[float], target_len: int) -> list[float]:
    """Resample a numeric series to `target_len` points using linear interpolation."""
    if not values or target_len <= 0:
        return []
    n = len(values)
    if n == 1:
        return [float(values[0])] * target_len
    if n == target_len:
        return [float(v) for v in values]
    out: list[float] = []
    for i in range(target_len):
        pos = i * (n - 1) / max(1, target_len - 1)
        lo = int(pos)
        hi = min(lo + 1, n - 1)
        frac = pos - lo
        out.append(float(values[lo]) * (1.0 - frac) + float(values[hi]) * frac)
    return out


def braille_sparkline(values: Sequence[float], *, width: int = 12) -> str:
    """Render a compact single-line Braille/block sparkline for inline tables."""
    if not values:
        return "·" * min(width, 6)
    pts = _resample(values, max(2, width * 2))
    vmax = max(pts)
    if vmax <= 0:
        return "⣀" * width

    chars: list[str] = []
    for cell_x in range(width):
        mask = 0
        for sub_x in (0, 1):
            idx = min(cell_x * 2 + sub_x, len(pts) - 1)
            norm = pts[idx] / vmax
            # Fill dots from bottom (row 3) upward to height
            dots = max(1, int(round(norm * 4))) if pts[idx] > 0 else 0
            for r in range(4 - dots, 4):
                mask |= _BRAILLE_BITS[r][sub_x]
        chars.append(chr(0x2800 + mask))
    return "".join(chars)


def braille_plot(
    values: Sequence[float],
    *,
    width: int = 44,
    height: int = 5,
    title: str = "",
    fmt_value: Callable[[float], str] | None = None,
    x_start_label: str = "",
    x_end_label: str = "",
) -> str:
    """Render a multi-row Unicode Braille area/line plot with Y-axis labels.

    Each character cell holds a 2x4 Braille pixel grid, giving (width*2) x (height*4)
    effective resolution in plain UTF-8 with zero third-party dependencies.
    """
    fmt = fmt_value or (lambda v: f"{v:.1f}")
    if not values:
        return f"{title}\n  (no timeseries samples yet)" if title else "(no timeseries samples yet)"

    px_w = max(4, width * 2)
    px_h = max(4, height * 4)
    pts = _resample(values, px_w)
    vmax = max(pts)
    scale_max = vmax if vmax > 0 else 1.0

    # Grid of cell bitmasks [row][col]
    grid = [[0 for _ in range(width)] for _ in range(height)]

    def set_pixel(px: int, py: int) -> None:
        if 0 <= px < px_w and 0 <= py < px_h:
            grid[py // 4][px // 2] |= _BRAILLE_BITS[py % 4][px % 2]

    prev_py: int | None = None
    for px, val in enumerate(pts):
        norm = max(0.0, min(1.0, val / scale_max))
        py = (px_h - 1) - int(round(norm * (px_h - 1)))
        # Fill subtle column beneath the curve for visual area readability
        for fill_y in range(py, px_h):
            if fill_y == py or (fill_y - py) % 2 == 0:
                set_pixel(px, fill_y)
        # Connect steep jumps cleanly
        if prev_py is not None and abs(py - prev_py) > 1:
            step = 1 if py > prev_py else -1
            for mid_y in range(prev_py, py, step):
                set_pixel(px, mid_y)
        prev_py = py

    top_lbl = fmt(vmax)
    mid_lbl = fmt(vmax / 2.0)
    bot_lbl = fmt(0.0)
    lbl_w = max(len(top_lbl), len(mid_lbl), len(bot_lbl), 6)

    lines: list[str] = []
    if title:
        lines.append(title)
    mid_row = height // 2
    for r in range(height):
        if r == 0:
            y_lbl = top_lbl.rjust(lbl_w)
        elif r == height - 1:
            y_lbl = bot_lbl.rjust(lbl_w)
        elif r == mid_row:
            y_lbl = mid_lbl.rjust(lbl_w)
        else:
            y_lbl = " " * lbl_w
        row_str = "".join(chr(0x2800 + mask) for mask in grid[r])
        lines.append(f"  {y_lbl} ┤{row_str}")

    axis_prefix = " " * (lbl_w + 3)
    lines.append(f"{axis_prefix}└{'─' * width}")
    if x_start_label or x_end_label:
        gap = max(1, width - len(x_start_label) - len(x_end_label))
        lines.append(f"{axis_prefix} {x_start_label}{' ' * gap}{x_end_label}")
    return "\n".join(lines)
