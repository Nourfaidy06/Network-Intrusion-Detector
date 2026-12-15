import time
from pathlib import Path

import psutil
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (QHBoxLayout, QLabel, QProgressBar, QVBoxLayout,
                               QWidget)

DISK = Path(__file__).anchor or "/"


def rate_text(n):
    for unit in ("B/s", "KB/s"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} MB/s"


class Meter(QWidget):
    def __init__(self, title, color):
        super().__init__()
        self.setObjectName("plain")
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 0, 0, 0)
        box.setSpacing(6)
        row = QHBoxLayout()
        self.value = QLabel("–")
        self.value.setObjectName("meterValue")
        row.addWidget(QLabel(title))
        row.addStretch()
        row.addWidget(self.value)
        box.addLayout(row)
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        self.bar.setStyleSheet(
            f"QProgressBar::chunk {{ background: {color}; border-radius: 3px; }}")
        box.addWidget(self.bar)

    def set(self, percent, text):
        self.bar.setValue(int(min(percent, 100)))
        self.value.setText(text)


class SystemStatus(QWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName("plain")
        box = QVBoxLayout(self)
        box.setContentsMargins(0, 6, 0, 0)
        box.setSpacing(18)
        self.cpu = Meter("CPU Usage", "#3b82f6")
        self.memory = Meter("Memory Usage", "#8b5cf6")
        self.disk = Meter("Disk Usage", "#f97316")
        self.network = Meter("Network I/O", "#22c55e")
        for meter in (self.cpu, self.memory, self.disk, self.network):
            box.addWidget(meter)
        box.addStretch()

        psutil.cpu_percent()
        io = psutil.net_io_counters()
        self.last_total = io.bytes_sent + io.bytes_recv
        self.last_time = time.time()
        self.peak = 1_000_000

        self.timer = QTimer(self)
        self.timer.timeout.connect(self.update_now)
        self.timer.start(1000)
        self.update_now()

    def update_now(self):
        cpu = psutil.cpu_percent()
        memory = psutil.virtual_memory().percent
        disk = psutil.disk_usage(DISK).percent
        io = psutil.net_io_counters()
        total = io.bytes_sent + io.bytes_recv
        now = time.time()
        rate = (total - self.last_total) / max(now - self.last_time, 0.001)
        self.last_total, self.last_time = total, now
        self.peak = max(self.peak, rate)

        self.cpu.set(cpu, f"{cpu:.0f}%")
        self.memory.set(memory, f"{memory:.0f}%")
        self.disk.set(disk, f"{disk:.0f}%")
        self.network.set(rate / self.peak * 100, rate_text(rate))
