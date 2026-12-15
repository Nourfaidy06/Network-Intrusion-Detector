import sys
import time
import os
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QColor, QFont, QPainter, QPixmap
from PySide6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QLabel,
                               QMainWindow, QMessageBox, QPushButton,
                               QSplashScreen, QStackedWidget, QVBoxLayout,
                               QWidget)

import theme
from about import AboutPage
from alerts import AlertsPage
from dashboard import Dashboard
from reports import AlertLogger, ReportsPage, open_folder
from settings import Settings, SettingsPage
from store import Store
from traffic import TrafficPage

PROJECT_DIR = Path(__file__).resolve().parent
if os.name == "nt":
    USER_DATA_DIR = Path(os.environ.get(
        "LOCALAPPDATA", Path.home() / "AppData" / "Local")) / "NIDS"
else:
    USER_DATA_DIR = Path(os.environ.get(
        "XDG_DATA_HOME", Path.home() / ".local" / "share")) / "NIDS"
LOGS = USER_DATA_DIR / "logs"
REPORTS = USER_DATA_DIR / "reports"
PAGES = ["Dashboard", "Alerts", "Traffic Monitor", "Reports", "Settings", "About"]
APP_TITLE = "Network Intrusion Detection System"

STATES = {"stopped": ("● Stopped", None),
          "live": ("● Live capture", "#22c55e"),
          "replay": ("● Replaying file", "#3b82f6")}


class Loader(QThread):
    ready = Signal()
    failed = Signal(str)

    def run(self):
        try:
            import worker  # slow: loads torch, scapy and the model
        except Exception as error:
            self.failed.emit(str(error))
            return
        self.ready.emit()


def make_splash():
    pixmap = QPixmap(460, 260)
    pixmap.fill(theme.color("bg"))
    painter = QPainter(pixmap)
    painter.setPen(QColor("#2563eb"))
    painter.drawRect(0, 0, 459, 259)
    painter.setPen(theme.color("text"))
    painter.setFont(QFont("Segoe UI", 30, QFont.Bold))
    painter.drawText(pixmap.rect().adjusted(0, 60, 0, 0),
                     Qt.AlignHCenter | Qt.AlignTop, "NIDS")
    painter.setPen(theme.color("muted"))
    painter.setFont(QFont("Segoe UI", 11))
    painter.drawText(pixmap.rect().adjusted(0, 120, 0, 0),
                     Qt.AlignHCenter | Qt.AlignTop, APP_TITLE)
    painter.end()
    return QSplashScreen(pixmap, Qt.WindowStaysOnTopHint)


class MainWindow(QMainWindow):
    def __init__(self, settings):
        super().__init__()
        self.settings = settings
        self.setWindowTitle(APP_TITLE)
        self.resize(1280, 800)
        self.worker = None
        self.run_state = "stopped"
        self.applied_theme = None
        self.beep_on = False
        self.last_beep = 0.0

        self.store = Store()
        self.logger = AlertLogger(LOGS)
        self.dashboard = Dashboard(self.store, lambda: self.show_page(1))
        self.alerts_page = AlertsPage(self.store)
        self.traffic_page = TrafficPage(self.store)
        self.reports_page = ReportsPage(self.store, REPORTS)
        self.settings_page = SettingsPage(
            settings, self.apply_settings, self.clear_data,
            lambda: open_folder(LOGS))
        self.about_page = AboutPage()
        self.page_widgets = [self.dashboard, self.alerts_page, self.traffic_page,
                             self.reports_page, self.settings_page,
                             self.about_page]

        root = QWidget()
        self.setCentralWidget(root)
        layout = QHBoxLayout(root)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.addWidget(self.build_sidebar())
        layout.addWidget(self.build_main(), 1)

        self.apply_settings()
        self.show_page(0)

        self.refresh_timer = QTimer(self)
        self.refresh_timer.timeout.connect(self.refresh_all)
        self.refresh_timer.start(500)

    def build_sidebar(self):
        sidebar = QWidget()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(210)
        box = QVBoxLayout(sidebar)
        box.setContentsMargins(12, 0, 12, 12)

        logo = QLabel("NIDS")
        logo.setObjectName("logo")
        box.addWidget(logo)

        self.buttons = []
        for i, name in enumerate(PAGES):
            button = QPushButton(name)
            button.setObjectName("nav")
            button.setCheckable(True)
            button.clicked.connect(lambda _, i=i: self.show_page(i))
            box.addWidget(button)
            self.buttons.append(button)

        box.addStretch()
        self.status = QLabel()
        box.addWidget(self.status)
        return sidebar

    def build_main(self):
        main = QWidget()
        box = QVBoxLayout(main)
        box.setContentsMargins(24, 20, 24, 20)

        header = QHBoxLayout()
        self.title = QLabel(APP_TITLE)
        self.title.setObjectName("title")
        header.addWidget(self.title)
        header.addStretch()

        self.theme_button = QPushButton()
        self.theme_button.setObjectName("secondary")
        self.theme_button.clicked.connect(self.toggle_theme)
        self.replay_button = QPushButton("Replay file…")
        self.replay_button.setObjectName("secondary")
        self.replay_button.clicked.connect(self.replay)
        self.start_button = QPushButton("Start live")
        self.start_button.setObjectName("primary")
        self.start_button.clicked.connect(lambda: self.start())
        self.stop_button = QPushButton("Stop")
        self.stop_button.setObjectName("secondary")
        self.stop_button.setEnabled(False)
        self.stop_button.clicked.connect(self.stop)
        for button in (self.theme_button, self.replay_button,
                       self.start_button, self.stop_button):
            header.addWidget(button)
        box.addLayout(header)

        self.pages = QStackedWidget()
        for page in self.page_widgets:
            self.pages.addWidget(page)
        box.addWidget(self.pages, 1)
        return main

    # ---- pages, theme and settings -------------------------------------

    def show_page(self, index):
        self.pages.setCurrentIndex(index)
        for i, button in enumerate(self.buttons):
            button.setChecked(i == index)
        self.title.setText(APP_TITLE if index == 0 else PAGES[index])
        self.refresh_all()

    def refresh_all(self):
        self.pages.currentWidget().refresh(self.store)
        self.logger.flush()

    def set_status(self, state):
        self.run_state = state
        text, color = STATES[state]
        self.status.setText(text)
        self.status.setStyleSheet(f"color: {color or theme.css('muted')};")

    def toggle_theme(self):
        self.settings.set("theme", "light" if theme.name == "dark" else "dark")
        self.apply_settings()
        self.settings_page.load()

    def apply_settings(self):
        s = self.settings
        if s.get("theme") != self.applied_theme:
            theme.set_theme(s.get("theme"))
            self.applied_theme = theme.name
            QApplication.instance().setStyleSheet(theme.stylesheet())
            self.theme_button.setText(
                "☀  Light mode" if theme.name == "dark" else "☾  Dark mode")
            self.set_status(self.run_state)
            for widget in self.findChildren(QWidget):
                widget.update()   # repaint the hand-drawn charts and tables
        self.store.low = s.get("low") / 100
        self.store.ignore_below = s.get("ignore") / 100
        self.logger.enabled = s.get("autosave")
        self.beep_on = s.get("beep")

    def clear_data(self):
        answer = QMessageBox.question(
            self, "Clear session data",
            "Remove all alerts, flows and statistics from this session?")
        if answer == QMessageBox.Yes:
            self.store.reset()
            self.refresh_all()

    # ---- capture --------------------------------------------------------

    def replay(self):
        start_dir = self.settings.get("replay_dir") or str(Path.home())
        path, _ = QFileDialog.getOpenFileName(
            self, "Open capture", start_dir, "Captures (*.pcap *.pcapng)")
        if path:
            self.settings.set("replay_dir", str(Path(path).parent))
            self.start(pcap=path)

    def start(self, pcap=None):
        from worker import Worker  # instant: the splash already imported it
        if self.worker and self.worker.isRunning():
            return
        self.store.reset()
        iface = None if pcap else (self.settings.get("iface") or None)
        self.worker = Worker(pcap=pcap, iface=iface)
        self.worker.flow_done.connect(self.on_flow)
        self.worker.finished.connect(self.on_finished)
        self.worker.start()
        self.set_status("replay" if pcap else "live")
        self.start_button.setEnabled(False)
        self.replay_button.setEnabled(False)
        self.stop_button.setEnabled(True)

    def stop(self):
        if self.worker:
            self.worker.stop()
            self.stop_button.setEnabled(False)

    def on_finished(self):
        self.set_status("stopped")
        self.start_button.setEnabled(True)
        self.replay_button.setEnabled(True)
        self.stop_button.setEnabled(False)
        self.refresh_all()

    def on_flow(self, flow):
        self.store.add(flow)
        if flow["label"] != "Benign":
            self.logger.write(flow)
            if self.beep_on and flow["severity"] == "Critical":
                self.beep()

    def beep(self):
        now = time.monotonic()
        if now - self.last_beep > 5:
            self.last_beep = now
            QApplication.beep()

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            self.worker.stop()
            self.worker.wait(3000)
        self.logger.close()
        event.accept()


def main():
    app = QApplication(sys.argv)
    settings = Settings()
    theme.set_theme(settings.get("theme"))
    app.setStyleSheet(theme.stylesheet())

    splash = make_splash()
    splash.show()
    app.processEvents()

    step = [0]

    def animate():
        step[0] += 1
        splash.showMessage("Loading detection model" + "." * (step[0] % 4),
                           Qt.AlignBottom | Qt.AlignHCenter,
                           theme.color("muted"))

    timer = QTimer()
    timer.timeout.connect(animate)
    timer.start(400)
    animate()

    windows = []

    def done():
        timer.stop()
        window = MainWindow(settings)
        windows.append(window)
        window.show()
        splash.finish(window)

    def failed(message):
        timer.stop()
        print("Could not load the detector:", message)
        splash.showMessage("Load failed. See the terminal.",
                           Qt.AlignBottom | Qt.AlignHCenter, QColor("#ef4444"))
        QTimer.singleShot(5000, app.quit)

    loader = Loader()
    loader.ready.connect(done)
    loader.failed.connect(failed)
    loader.start()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
