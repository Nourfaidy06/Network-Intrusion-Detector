from PySide6.QtWidgets import (QFrame, QHBoxLayout, QLabel, QPushButton,
                               QVBoxLayout, QWidget)

from alerts import AlertsTable, section
from charts import DonutChart, TrafficChart
from status import SystemStatus

CARDS = ["Total Alerts", "Critical Alerts", "Flows Analysed",
         "Traffic Analysed", "Active Connections"]


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.2f} TB"


class StatCard(QFrame):
    def __init__(self, title):
        super().__init__()
        self.setObjectName("card")
        box = QVBoxLayout(self)
        box.setContentsMargins(16, 14, 16, 14)
        name = QLabel(title)
        name.setObjectName("cardTitle")
        self.value = QLabel("0")
        self.value.setObjectName("cardValue")
        box.addWidget(name)
        box.addWidget(self.value)
        box.addStretch()


class Dashboard(QWidget):
    def __init__(self, store, on_view_all):
        super().__init__()
        self.store = store
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 12, 0, 0)
        box.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(14)
        self.cards = {}
        for title in CARDS:
            card = StatCard(title)
            top.addWidget(card, 1)
            self.cards[title] = card
        box.addLayout(top)

        middle = QHBoxLayout()
        middle.setSpacing(14)
        self.traffic = TrafficChart()
        self.donut = DonutChart()
        traffic_card = section("Traffic Overview (flows per 10 s)", self.traffic)
        donut_card = section("Top Attack Types", self.donut)
        traffic_card.setMinimumHeight(240)
        middle.addWidget(traffic_card, 3)
        middle.addWidget(donut_card, 2)
        box.addLayout(middle, 1)

        lower = QHBoxLayout()
        lower.setSpacing(14)
        view_all = QPushButton("View all")
        view_all.setObjectName("secondary")
        view_all.clicked.connect(on_view_all)
        self.table = AlertsTable(store, limit=5)
        recent = section("Recent Alerts", self.table, view_all)
        recent.setMinimumHeight(300)
        status = section("System Status", SystemStatus())
        status.setMinimumWidth(300)
        lower.addWidget(recent, 3)
        lower.addWidget(status, 2)
        box.addLayout(lower, 1)

    def refresh(self, store):
        values = {
            "Total Alerts": f"{store.alerts:,}",
            "Critical Alerts": f"{store.critical:,}",
            "Flows Analysed": f"{store.flows:,}",
            "Traffic Analysed": human_bytes(store.bytes),
            "Active Connections": f"{store.active:,}",
        }
        for title, text in values.items():
            self.cards[title].value.setText(text)
        self.table.alerts_model.reload()
        self.traffic.refresh(store)
        self.donut.refresh(store)
