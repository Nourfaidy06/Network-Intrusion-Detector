from PySide6.QtCore import QSettings, Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QLabel,
                               QPushButton, QScrollArea, QSlider, QVBoxLayout,
                               QWidget)

from alerts import section

DEFAULTS = {"theme": "dark", "iface": "", "low": 80, "ignore": 0,
            "beep": False, "autosave": False, "replay_dir": ""}


class Settings:
    def __init__(self):
        self.q = QSettings("NIDS-Project", "NIDS")

    def get(self, key):
        default = DEFAULTS[key]
        value = self.q.value(key, default)
        if isinstance(default, bool):
            return str(value).lower() in ("true", "1")
        if isinstance(default, int):
            try:
                return int(value)
            except (TypeError, ValueError):
                return default
        return str(value)

    def set(self, key, value):
        self.q.setValue(key, value)


def list_interfaces():
    try:
        from scapy.all import conf
        try:
            from scapy.all import get_working_ifaces
            ifaces = get_working_ifaces()
        except ImportError:
            ifaces = list(conf.ifaces.values())
    except Exception:
        return []
    found = []
    for iface in ifaces:
        ip = getattr(iface, "ip", "") or ""
        description = getattr(iface, "description", "") or ""
        label = iface.name
        if ip and ip != "0.0.0.0":
            label += f"  ·  {ip}"
        if description and description != iface.name:
            label += f"  ({description})"
        found.append((iface.name, label))
    return found


def row(title, hint, control):
    box = QHBoxLayout()
    text = QVBoxLayout()
    text.setSpacing(2)
    note = QLabel(hint)
    note.setObjectName("muted")
    note.setWordWrap(True)
    text.addWidget(QLabel(title))
    text.addWidget(note)
    box.addLayout(text, 1)
    box.addWidget(control)
    return box


def group(title, rows):
    body = QWidget()
    body.setObjectName("plain")
    layout = QVBoxLayout(body)
    layout.setContentsMargins(0, 0, 0, 0)
    layout.setSpacing(16)
    for item in rows:
        layout.addLayout(item) if not isinstance(item, QWidget) else layout.addWidget(item)
    return section(title, body)


def make_slider(minimum, maximum):
    holder = QWidget()
    holder.setObjectName("plain")
    line = QHBoxLayout(holder)
    line.setContentsMargins(0, 0, 0, 0)
    slider = QSlider(Qt.Horizontal)
    slider.setRange(minimum, maximum)
    slider.setFixedWidth(200)
    value = QLabel()
    value.setMinimumWidth(44)
    value.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
    line.addWidget(slider)
    line.addWidget(value)
    return holder, slider, value


class SettingsPage(QScrollArea):
    def __init__(self, settings, apply, clear_data, open_logs):
        super().__init__()
        self.settings, self.apply = settings, apply
        self.loaded_ifaces = False
        self.setWidgetResizable(True)
        inner = QWidget()
        self.setWidget(inner)
        box = QVBoxLayout(inner)
        box.setContentsMargins(0, 12, 12, 12)
        box.setSpacing(14)

        self.theme = QComboBox()
        self.theme.addItems(["Dark", "Light"])
        self.theme.currentIndexChanged.connect(
            lambda i: self.changed("theme", "dark" if i == 0 else "light"))
        box.addWidget(group("Appearance", [
            row("Theme", "Also available from the button in the top bar.",
                self.theme)]))

        self.iface = QComboBox()
        self.iface.setMinimumWidth(340)
        self.iface.addItem("Default adapter", "")
        self.iface.currentIndexChanged.connect(
            lambda i: self.changed("iface", self.iface.itemData(i) or ""))
        refresh = QPushButton("Refresh list")
        refresh.setObjectName("secondary")
        refresh.clicked.connect(self.refresh_ifaces)
        holder = QWidget()
        holder.setObjectName("plain")
        line = QHBoxLayout(holder)
        line.setContentsMargins(0, 0, 0, 0)
        line.addWidget(self.iface)
        line.addWidget(refresh)
        box.addWidget(group("Capture", [
            row("Network adapter",
                "Used the next time you press Start live. Pick the adapter that "
                "has your Wi-Fi or hotspot address. Replaying a file ignores "
                "this.", holder)]))

        low, self.low, self.low_label = make_slider(50, 99)
        ignore, self.ignore, self.ignore_label = make_slider(0, 95)
        self.low.valueChanged.connect(lambda v: self.slide("low", v, self.low_label))
        self.ignore.valueChanged.connect(
            lambda v: self.slide("ignore", v, self.ignore_label))
        box.addWidget(group("Detection", [
            row("Low-confidence threshold",
                "Attack predictions below this confidence get Low severity and "
                "count as Suspicious on the chart.", low),
            row("Ignore attack predictions below",
                "Treat weak attack predictions as normal traffic. Raising it "
                "hides false alarms but can also hide real attacks. Applies to "
                "new flows only.", ignore)]))

        self.beep = QCheckBox("Enabled")
        self.beep.toggled.connect(lambda v: self.changed("beep", v))
        self.autosave = QCheckBox("Enabled")
        self.autosave.toggled.connect(lambda v: self.changed("autosave", v))
        logs = QPushButton("Open logs folder")
        logs.setObjectName("secondary")
        logs.clicked.connect(open_logs)
        box.addWidget(group("Alerts", [
            row("Sound on critical alerts",
                "Plays the system beep, at most once every 5 seconds.", self.beep),
            row("Auto-save every alert to CSV",
                "Writes a daily file in the logs folder, so nothing is lost "
                "beyond the 1,000 alerts kept in memory.", self.autosave),
            row("Alert logs", "Where the auto-saved files go.", logs)]))

        clear = QPushButton("Clear session data")
        clear.setObjectName("secondary")
        clear.clicked.connect(clear_data)
        reset = QPushButton("Reset settings")
        reset.setObjectName("secondary")
        reset.clicked.connect(self.reset)
        box.addWidget(group("Data", [
            row("Session data", "Removes all alerts, flows and statistics "
                "from this session.", clear),
            row("Defaults", "Restores every setting on this page.", reset)]))
        box.addStretch(1)

        self.load()

    def changed(self, key, value):
        self.settings.set(key, value)
        self.apply()

    def slide(self, key, value, label):
        label.setText(f"{value}%")
        self.changed(key, value)

    def load(self):
        s = self.settings
        controls = (self.theme, self.low, self.ignore, self.beep, self.autosave)
        for widget in controls:
            widget.blockSignals(True)
        self.theme.setCurrentIndex(0 if s.get("theme") == "dark" else 1)
        self.low.setValue(s.get("low"))
        self.low_label.setText(f"{s.get('low')}%")
        self.ignore.setValue(s.get("ignore"))
        self.ignore_label.setText(f"{s.get('ignore')}%")
        self.beep.setChecked(s.get("beep"))
        self.autosave.setChecked(s.get("autosave"))
        for widget in controls:
            widget.blockSignals(False)

    def reset(self):
        for key, value in DEFAULTS.items():
            if key != "replay_dir":
                self.settings.set(key, value)
        self.load()
        self.refresh_ifaces()
        self.apply()

    def refresh_ifaces(self):
        saved = self.settings.get("iface")
        self.iface.blockSignals(True)
        self.iface.clear()
        self.iface.addItem("Default adapter", "")
        for name, label in list_interfaces():
            self.iface.addItem(label, name)
        index = self.iface.findData(saved)
        if saved and index < 0:
            self.iface.addItem(f"{saved} (not found)", saved)
            index = self.iface.count() - 1
        self.iface.setCurrentIndex(max(index, 0))
        self.iface.blockSignals(False)

    def showEvent(self, event):
        super().showEvent(event)
        if not self.loaded_ifaces:   # listing adapters can be slow on Windows
            self.loaded_ifaces = True
            self.refresh_ifaces()

    def refresh(self, store=None):
        pass
