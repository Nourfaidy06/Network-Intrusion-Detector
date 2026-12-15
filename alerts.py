from datetime import datetime

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QRectF, Qt
from PySide6.QtGui import QColor, QPainter
from PySide6.QtWidgets import (QAbstractItemView, QComboBox, QFrame,
                               QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QStyle, QStyledItemDelegate, QTableView,
                               QVBoxLayout, QWidget)

import theme
from store import CLASS_COLORS, human_bytes

ATTACKS = list(CLASS_COLORS)
ALERT_COLUMNS = ["Time", "Type", "Source IP", "Destination", "Port",
                 "Confidence", "Severity", "Action"]
FLOW_COLUMNS = ["Time", "Type", "Source IP", "Destination", "Port", "Protocol",
                "Packets", "Bytes", "Duration", "Confidence"]
WIDTHS = {"Time": 130, "Port": 70, "Protocol": 90, "Packets": 90,
          "Bytes": 100, "Duration": 90}
SEVERITY_COLORS = {"Critical": "#ef4444", "High": "#f97316",
                   "Medium": "#eab308", "Low": "#22c55e"}
NORMAL_COLOR = "#3b82f6"


def section(title, body, action=None):
    """A titled card, used by every page."""
    card = QFrame()
    card.setObjectName("card")
    box = QVBoxLayout(card)
    box.setContentsMargins(16, 14, 16, 14)
    head = QHBoxLayout()
    label = QLabel(title)
    label.setObjectName("sectionTitle")
    head.addWidget(label)
    head.addStretch()
    if action:
        head.addWidget(action)
    box.addLayout(head)
    box.addWidget(body, 1)
    return card


class AlertsModel(QAbstractTableModel):
    def __init__(self, store, limit=None, source="recent",
                 columns=ALERT_COLUMNS):
        super().__init__()
        self.store, self.limit = store, limit
        self.source, self.columns = source, columns
        self.kind = None     # class filter, None = all
        self.text = ""       # IP filter
        self.rows = []
        self.token = None

    def reload(self, force=False):
        """Rebuild the rows if anything changed. Returns True if it did."""
        s = self.store
        counter = s.flows if self.source == "log" else s.alerts
        token = (counter, self.kind, self.text, s.generation)
        if not force and token == self.token:
            return False
        self.token = token
        rows = []
        for a in reversed(getattr(s, self.source)):
            if self.kind not in (None, a["label"]):
                continue
            if self.text and self.text not in a["src"] and self.text not in a["dst"]:
                continue
            rows.append(a)
            if self.limit and len(rows) >= self.limit:
                break
        self.beginResetModel()
        self.rows = rows
        self.endResetModel()
        return True

    def rowCount(self, parent=QModelIndex()):
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):
        return len(self.columns)

    def headerData(self, section, orientation, role=Qt.DisplayRole):
        if orientation == Qt.Horizontal and role == Qt.DisplayRole:
            return self.columns[section]

    def data(self, index, role=Qt.DisplayRole):
        if role == Qt.UserRole:
            return self.rows[index.row()]


class CellDelegate(QStyledItemDelegate):
    def paint(self, painter, option, index):
        a = index.data(Qt.UserRole)
        column = index.model().columns[index.column()]
        r = option.rect
        painter.save()
        painter.setRenderHint(QPainter.Antialiasing)

        if option.state & QStyle.State_Selected:
            painter.fillRect(r, theme.color("select"))
        painter.setPen(theme.color("line"))
        painter.drawLine(r.bottomLeft(), r.bottomRight())

        area = r.adjusted(10, 0, -6, 0)
        severity = a.get("severity", "None")
        if column == "Type":
            dot = QColor(CLASS_COLORS.get(a["label"], NORMAL_COLOR))
            painter.setPen(Qt.NoPen)
            painter.setBrush(dot)
            painter.drawEllipse(area.left(), r.center().y() - 4, 8, 8)
            self.text(painter, area.adjusted(16, 0, 0, 0), a["label"])
        elif column == "Confidence":
            self.bar(painter, area, a["confidence"],
                     SEVERITY_COLORS.get(severity, NORMAL_COLOR))
        elif column == "Severity":
            if severity in SEVERITY_COLORS:
                self.badge(painter, area, severity, SEVERITY_COLORS[severity])
            else:
                self.text(painter, area, "–", theme.color("faint"))
        elif column == "Action":
            self.badge(painter, area, "Logged", "#3b82f6")
        elif column == "Time":
            stamp = datetime.fromtimestamp(a["time"]).strftime("%b %d %H:%M:%S")
            self.text(painter, area, stamp, theme.color("muted"))
        else:
            value = {"Source IP": a["src"], "Destination": a["dst"],
                     "Port": str(a["dport"]), "Protocol": a["proto"],
                     "Packets": f"{a['packets']:,}",
                     "Bytes": human_bytes(a["bytes"]),
                     "Duration": f"{a['duration']:.2f} s"}[column]
            self.text(painter, area, value)
        painter.restore()

    @staticmethod
    def text(painter, rect, text, color=None):
        painter.setPen(color or theme.color("text"))
        text = painter.fontMetrics().elidedText(text, Qt.ElideRight, rect.width())
        painter.drawText(rect, Qt.AlignVCenter | Qt.AlignLeft, text)

    @staticmethod
    def badge(painter, rect, text, color):
        c = QColor(color)
        fill = QColor(c)
        fill.setAlpha(45)
        font = painter.font()
        font.setPointSize(9)
        font.setBold(True)
        painter.setFont(font)
        width = painter.fontMetrics().horizontalAdvance(text) + 20
        box = QRectF(rect.left(), rect.center().y() - 11, width, 22)
        painter.setPen(Qt.NoPen)
        painter.setBrush(fill)
        painter.drawRoundedRect(box, 6, 6)
        painter.setPen(c)
        painter.drawText(box, Qt.AlignCenter, text)

    @staticmethod
    def bar(painter, rect, value, color):
        track = QRectF(rect.left(), rect.center().y() - 3,
                       max(rect.width() - 46, 10), 6)
        painter.setPen(Qt.NoPen)
        painter.setBrush(theme.color("track"))
        painter.drawRoundedRect(track, 3, 3)
        painter.setBrush(QColor(color))
        painter.drawRoundedRect(
            QRectF(track.left(), track.top(), track.width() * value, 6), 3, 3)
        painter.setPen(theme.color("text"))
        painter.drawText(QRectF(track.right() + 8, rect.top(), 40, rect.height()),
                         Qt.AlignVCenter | Qt.AlignLeft, f"{value:.0%}")


class AlertsTable(QTableView):
    def __init__(self, store, limit=None, source="recent",
                 columns=ALERT_COLUMNS, empty="No alerts yet"):
        super().__init__()
        self.empty = empty
        self.alerts_model = AlertsModel(store, limit, source, columns)
        self.setModel(self.alerts_model)
        self.setItemDelegate(CellDelegate(self))
        self.setShowGrid(False)
        self.setFocusPolicy(Qt.NoFocus)
        self.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.verticalHeader().setVisible(False)
        self.verticalHeader().setDefaultSectionSize(40)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        if limit:
            self.setVerticalScrollBarPolicy(Qt.ScrollBarAlwaysOff)

        header = self.horizontalHeader()
        header.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        header.setHighlightSections(False)
        header.setSectionResizeMode(QHeaderView.Stretch)
        for i, name in enumerate(columns):
            if name in WIDTHS:  # fixed: the delegate paints by hand, so
                header.setSectionResizeMode(i, QHeaderView.Fixed)  # Qt can't
                self.setColumnWidth(i, WIDTHS[name])               # measure it

    def refresh(self, force=False):
        """Reload and keep the scroll position, so reading isn't interrupted."""
        bar = self.verticalScrollBar()
        value = bar.value()
        if self.alerts_model.reload(force):
            self.doItemsLayout()
            bar.setValue(value)

    def paintEvent(self, event):
        super().paintEvent(event)
        if self.alerts_model.rowCount() == 0:
            painter = QPainter(self.viewport())
            painter.setPen(theme.color("faint"))
            painter.drawText(self.viewport().rect(), Qt.AlignCenter, self.empty)


class AlertsPage(QWidget):
    def __init__(self, store):
        super().__init__()
        self.store = store
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 12, 0, 0)

        bar = QHBoxLayout()
        self.filter = QComboBox()
        self.filter.addItems(["All types"] + ATTACKS)
        self.filter.currentTextChanged.connect(self.on_filter)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by IP address…")
        self.search.setMaximumWidth(260)
        self.search.textChanged.connect(self.on_search)
        self.count = QLabel("")
        self.count.setObjectName("muted")
        bar.addWidget(self.filter)
        bar.addWidget(self.search)
        bar.addWidget(self.count)
        bar.addStretch()
        box.addLayout(bar)

        self.table = AlertsTable(store)
        box.addWidget(section("All alerts", self.table), 1)

    def on_filter(self, text):
        self.table.alerts_model.kind = None if text == "All types" else text
        self.refresh(force=True)

    def on_search(self, text):
        self.table.alerts_model.text = text.strip()
        self.refresh(force=True)

    def refresh(self, store=None, force=False):
        self.table.refresh(force)
        shown = len(self.table.alerts_model.rows)
        self.count.setText(f"Showing {shown:,} of {self.store.alerts:,} alerts "
                           f"(latest 1,000 kept)")
