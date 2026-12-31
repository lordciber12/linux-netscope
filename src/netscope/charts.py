"""Chart geometry as pure functions (no tkinter): the GUI only draws what is computed here.

Coordinates are canvas pixels (origin top-left, y grows downwards). ``pad`` is
``(left, top, right, bottom)`` inside a ``width`` x ``height`` canvas.
"""
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

DEFAULT_PAD = (56, 12, 12, 26)


def nice_max(value):
    """Round a positive maximum up to 1/2/5 x 10^n so axis labels are readable."""
    if value is None or value <= 0:
        return 1.0
    mag = 1.0
    while value > 10 * mag:
        mag *= 10
    while value < mag and mag > 1e-9:
        mag /= 10
    for m in (1, 2, 5, 10):
        if value <= m * mag:
            return m * mag
    return 10 * mag


def plot_box(width, height, pad=DEFAULT_PAD):
    """-> (x0, y0, x1, y1) of the drawable plot area (never inverted, even on tiny canvases)."""
    left, top, right, bottom = pad
    x1 = max(left + 1, width - right)
    y1 = max(top + 1, height - bottom)
    return (left, top, x1, y1)


def _ticks(box, ymax, n=4):
    x0, y0, x1, y1 = box
    return [(y1 - (y1 - y0) * i / float(n), ymax * i / float(n)) for i in range(n + 1)]


@dataclass
class LineChart:
    box: Tuple[float, float, float, float]
    ymax: float
    segments: List[List[Tuple[float, float]]] = field(default_factory=list)   # polylines (>= 2 points)
    dots: List[Tuple[float, float]] = field(default_factory=list)             # isolated good samples
    loss_markers: List[Tuple[float, float]] = field(default_factory=list)     # x, y on the x axis
    ticks: List[Tuple[float, float]] = field(default_factory=list)            # (y pixel, value)
    count: int = 0


def line_chart(samples, width, height, pad=DEFAULT_PAD, ymax=None):
    """Latency line chart. ``samples``: chronological ms values, ``None`` = lost probe.

    The line is broken at a loss and a marker is placed on the x axis at that position, so
    loss can never be mistaken for a fast reply.
    """
    box = plot_box(width, height, pad)
    x0, y0, x1, y1 = box
    good = [s for s in samples if s is not None and s >= 0]
    top = nice_max(ymax if ymax else (max(good) * 1.1 if good else 1.0))
    n = len(samples)
    chart = LineChart(box, top, ticks=_ticks(box, top), count=n)

    def xpos(i):
        return (x0 + x1) / 2.0 if n == 1 else x0 + (x1 - x0) * i / float(n - 1)

    run = []

    def flush():
        if len(run) >= 2:
            chart.segments.append(list(run))
        elif len(run) == 1:
            chart.dots.append(run[0])
        del run[:]

    for i, s in enumerate(samples):
        if s is None or s < 0:
            flush()
            chart.loss_markers.append((xpos(i), y1))
        else:
            run.append((xpos(i), y1 - (y1 - y0) * min(s, top) / top))
    flush()
    return chart


@dataclass
class Bar:
    label: str
    total: float
    rx: Tuple[float, float, float, float]       # (x0, y0, x1, y1) download, bottom of the stack
    tx: Tuple[float, float, float, float]       # upload, stacked above rx


@dataclass
class BarChart:
    box: Tuple[float, float, float, float]
    ymax: float
    bars: List[Bar] = field(default_factory=list)
    ticks: List[Tuple[float, float]] = field(default_factory=list)


def bar_chart(rows, width, height, pad=DEFAULT_PAD, gap=0.25):
    """Stacked bar chart. ``rows``: chronological ``(label, rx_bytes, tx_bytes)``."""
    box = plot_box(width, height, pad)
    x0, y0, x1, y1 = box
    top = nice_max(max([rx + tx for _l, rx, tx in rows] or [0]))
    chart = BarChart(box, top, ticks=_ticks(box, top))
    n = len(rows)
    if not n:
        return chart
    slot = (x1 - x0) / float(n)
    bw = slot * (1.0 - gap)
    scale = (y1 - y0) / top
    for i, (label, rx, tx) in enumerate(rows):
        bx0 = x0 + slot * i + (slot - bw) / 2.0
        bx1 = bx0 + bw
        rx_top = y1 - max(rx, 0) * scale
        tx_top = rx_top - max(tx, 0) * scale
        chart.bars.append(Bar(label, rx + tx, (bx0, rx_top, bx1, y1), (bx0, tx_top, bx1, rx_top)))
    return chart


def short_label(label):
    """Bucket label ('2026-05-01 13', '2026-05-01', '2026-05') -> compact axis text."""
    label = str(label)
    if len(label) >= 13:
        return label[11:13] + "h"
    if len(label) >= 10:
        return label[5:10]
    return label


def thin_labels(count, max_labels):
    """Indexes of the bars that get an axis label (evenly spread, always the last one)."""
    if count <= 0:
        return []
    if count <= max_labels:
        return list(range(count))
    step = -(-count // max(1, max_labels))
    idx = list(range(count - 1, -1, -step))
    return sorted(idx)
