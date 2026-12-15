from datetime import datetime

from PySide6.QtCore import QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QWidget

import theme
from store import BUCKET, CLASS_COLORS

ATTACKS = list(CLASS_COLORS)


def nice(n):
    """Round a maximum up to 4, 8, 20, 40, 80, 200... so 4 grid steps are tidy."""
    for k in range(10):
        for m in (4, 8, 20):
            if m * 10 ** k >= n:
                return m * 10 ** k
    return n


class TrafficChart(QWidget):
    LINES = [("normal", "Normal Traffic", "#3b82f6"),
             ("suspicious", "Suspicious Traffic", "#eab308"),
             ("malicious", "Malicious Traffic", "#ef4444")]

    def __init__(self):
        super().__init__()
        self.data = None
        self.setMinimumHeight(190)

    def refresh(self, store):
        self.data = store.series()
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)

        x = 0
        for _, name, color in self.LINES:
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(color))
            p.drawEllipse(QPointF(x + 4, 10), 4, 4)
            p.setPen(theme.color("muted"))
            p.drawText(QPointF(x + 14, 14), name)
            x += p.fontMetrics().horizontalAdvance(name) + 34

        plot = QRectF(46, 32, self.width() - 46 - 34, self.height() - 32 - 26)
        if not self.data:
            p.setPen(theme.color("faint"))
            p.drawText(plot, Qt.AlignCenter, "No traffic yet")
            return

        top = nice(max(max(self.data[key]) for key, _, _ in self.LINES))
        for i in range(5):
            y = plot.bottom() - plot.height() * i / 4
            p.setPen(theme.color("line"))
            p.drawLine(QPointF(plot.left(), y), QPointF(plot.right(), y))
            p.setPen(theme.color("faint"))
            p.drawText(QRectF(0, y - 9, 40, 18),
                       Qt.AlignRight | Qt.AlignVCenter, f"{top * i // 4:,}")

        n = len(self.data["normal"])
        for key, _, color in self.LINES:
            path = QPainterPath()
            for i, value in enumerate(self.data[key]):
                point = QPointF(plot.left() + plot.width() * i / (n - 1),
                                plot.bottom() - plot.height() * value / top)
                path.moveTo(point) if i == 0 else path.lineTo(point)
            p.setPen(QPen(QColor(color), 2))
            p.setBrush(Qt.NoBrush)
            p.drawPath(path)

        p.setPen(theme.color("faint"))
        for i in range(5):
            index = round((n - 1) * i / 4)
            when = datetime.fromtimestamp(
                self.data["start"] + index * BUCKET).strftime("%H:%M:%S")
            x = plot.left() + plot.width() * index / (n - 1)
            p.drawText(QRectF(x - 35, plot.bottom() + 6, 70, 16),
                       Qt.AlignCenter, when)


class DonutChart(QWidget):
    def __init__(self):
        super().__init__()
        self.counts = {}
        self.setMinimumHeight(190)

    def refresh(self, store):
        counts = {name: store.by_class.get(name, 0) for name in ATTACKS}
        if counts != self.counts:
            self.counts = counts
            self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        total = sum(self.counts.values())

        size = min(self.height() - 16, self.width() * 0.5)
        thick = size * 0.16
        rect = QRectF(8 + thick / 2, (self.height() - size) / 2 + thick / 2,
                      size - thick, size - thick)

        pen = QPen(theme.color("track"), thick)
        pen.setCapStyle(Qt.FlatCap)
        p.setPen(pen)
        p.setBrush(Qt.NoBrush)
        p.drawEllipse(rect)

        if total:
            angle = 90 * 16   # start at the top, go clockwise
            for name in ATTACKS:
                n = self.counts.get(name, 0)
                if not n:
                    continue
                span = -round(n / total * 360 * 16)
                pen.setColor(QColor(CLASS_COLORS[name]))
                p.setPen(pen)
                p.drawArc(rect, angle, span)
                angle += span

        big = QFont(p.font())
        big.setPointSize(18)
        big.setBold(True)
        p.setFont(big)
        p.setPen(theme.color("text"))
        p.drawText(rect.adjusted(0, -10, 0, -10), Qt.AlignCenter, f"{total:,}")
        small = QFont(big)
        small.setPointSize(9)
        small.setBold(False)
        p.setFont(small)
        p.setPen(theme.color("muted"))
        p.drawText(rect.adjusted(0, 28, 0, 28), Qt.AlignCenter, "Total alerts")

        p.setFont(QFont(self.font()))
        left = 8 + size + 22
        row = 30
        y = self.height() / 2 - row * len(ATTACKS) / 2
        for name in ATTACKS:
            n = self.counts.get(name, 0)
            share = n / total * 100 if total else 0
            p.setPen(Qt.NoPen)
            p.setBrush(QColor(CLASS_COLORS[name]))
            p.drawEllipse(QPointF(left + 4, y + row / 2), 4, 4)
            p.setPen(theme.color("text"))
            p.drawText(QRectF(left + 16, y, 100, row),
                       Qt.AlignLeft | Qt.AlignVCenter, name)
            p.setPen(theme.color("muted"))
            p.drawText(QRectF(left, y, self.width() - left - 8, row),
                       Qt.AlignRight | Qt.AlignVCenter,
                       f"{share:.1f}% ({n:,})")
            y += row


class BarList(QWidget):
    """Rows of label, value text and a data bar. Items: (label, value, text, color)."""
    ROW = 34

    def __init__(self, rows=4, empty="No data yet"):
        super().__init__()
        self.items, self.empty = [], empty
        self.setMinimumHeight(self.ROW * rows)

    def set_items(self, items):
        if items != self.items:
            self.items = items
            self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w = self.width()
        if not self.items:
            p.setPen(theme.color("faint"))
            p.drawText(self.rect(), Qt.AlignCenter, self.empty)
            return
        top = max(value for _, value, _, _ in self.items) or 1
        for i, (label, value, text, color) in enumerate(self.items):
            y = i * self.ROW
            label = p.fontMetrics().elidedText(label, Qt.ElideRight, int(w * 0.55))
            p.setPen(theme.color("text"))
            p.drawText(QRectF(0, y, w * 0.55, 20),
                       Qt.AlignLeft | Qt.AlignVCenter, label)
            p.setPen(theme.color("muted"))
            p.drawText(QRectF(w * 0.4, y, w * 0.6, 20),
                       Qt.AlignRight | Qt.AlignVCenter, text)
            p.setPen(Qt.NoPen)
            p.setBrush(theme.color("track"))
            p.drawRoundedRect(QRectF(0, y + 24, w, 6), 3, 3)
            if value:
                p.setBrush(QColor(color))
                p.drawRoundedRect(QRectF(0, y + 24, w * value / top, 6), 3, 3)
