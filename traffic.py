import time

from PySide6.QtWidgets import (QComboBox, QHBoxLayout, QLabel, QLineEdit,
                               QPushButton, QVBoxLayout, QWidget)

from alerts import ATTACKS, FLOW_COLUMNS, AlertsTable, section
from charts import BarList
from dashboard import StatCard
from store import human_bytes

CARDS = ["Flows / second", "Active Connections", "Alert Rate", "Traffic Analysed"]
PROTOCOL_COLORS = {"TCP": "#3b82f6", "UDP": "#8b5cf6", "ICMP": "#14b8a6"}
PORT_NAMES = {20: "FTP data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP",
              53: "DNS", 67: "DHCP", 80: "HTTP", 110: "POP3", 123: "NTP",
              143: "IMAP", 443: "HTTPS", 445: "SMB", 3306: "MySQL",
              3389: "RDP", 8080: "HTTP alt"}


def port_label(port):
    return f"{port} · {PORT_NAMES[port]}" if port in PORT_NAMES else str(port)


class TrafficPage(QWidget):
    def __init__(self, store):
        super().__init__()
        self.store = store
        self.paused = False
        self.rate = 0.0
        self.last_time = time.monotonic()
        self.last_flows = 0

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

        bar = QHBoxLayout()
        self.kind = QComboBox()
        self.kind.addItems(["All traffic", "Benign"] + ATTACKS)
        self.kind.currentTextChanged.connect(self.on_filter)
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filter by IP address…")
        self.search.setMaximumWidth(260)
        self.search.textChanged.connect(self.on_search)
        self.pause = QPushButton("Pause")
        self.pause.setObjectName("secondary")
        self.pause.clicked.connect(self.toggle_pause)
        self.count = QLabel("")
        self.count.setObjectName("muted")
        for widget in (self.kind, self.search, self.pause, self.count):
            bar.addWidget(widget)
        bar.addStretch()
        box.addLayout(bar)

        self.table = AlertsTable(store, source="log", columns=FLOW_COLUMNS,
                                 empty="No flows yet")
        box.addWidget(section("Live flows", self.table), 1)

        lower = QHBoxLayout()
        lower.setSpacing(14)
        self.sources = BarList(4, "No sources yet")
        self.protocols = BarList(4, "No traffic yet")
        self.ports = BarList(4, "No traffic yet")
        for title, widget in (("Top Sources", self.sources),
                              ("Protocols", self.protocols),
                              ("Top Destination Ports", self.ports)):
            lower.addWidget(section(title, widget), 1)
        box.addLayout(lower)

    def on_filter(self, text):
        self.table.alerts_model.kind = None if text == "All traffic" else text
        self.refresh(force=True)

    def on_search(self, text):
        self.table.alerts_model.text = text.strip()
        self.refresh(force=True)

    def toggle_pause(self):
        self.paused = not self.paused
        self.pause.setText("Resume" if self.paused else "Pause")
        if not self.paused:
            self.refresh(force=True)

    def refresh(self, store=None, force=False):
        s = self.store
        now = time.monotonic()
        elapsed = now - self.last_time
        if elapsed >= 1:
            self.rate = max(s.flows - self.last_flows, 0) / elapsed
            self.last_time, self.last_flows = now, s.flows

        alert_rate = s.alerts / s.flows * 100 if s.flows else 0
        values = {"Flows / second": f"{self.rate:,.1f}",
                  "Active Connections": f"{s.active:,}",
                  "Alert Rate": f"{alert_rate:.1f}%",
                  "Traffic Analysed": human_bytes(s.bytes)}
        for title, text in values.items():
            self.cards[title].value.setText(text)

        self.sources.set_items([
            (ip, n, f"{n:,} flows · {s.source_alerts.get(ip, 0):,} alerts",
             "#ef4444" if s.source_alerts.get(ip) else "#3b82f6")
            for ip, n in s.sources.most_common(4)])

        total = sum(s.protocols.values())
        self.protocols.set_items([
            (name, n, f"{n:,} · {n / total:.1%}",
             PROTOCOL_COLORS.get(name, "#6b7280"))
            for name, n in s.protocols.most_common(4)])

        self.ports.set_items([
            (port_label(port), n, f"{n:,} flows", "#22c55e")
            for port, n in s.ports.most_common(4)])

        if not self.paused or force:
            self.table.refresh(force)
            self.count.setText(
                f"Showing {len(self.table.alerts_model.rows):,} of the latest "
                f"{len(s.log):,} flows")
