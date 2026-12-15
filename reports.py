import csv
import html
from datetime import date, datetime
from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QFileDialog, QHBoxLayout, QLabel, QPushButton,
                               QVBoxLayout, QWidget)

from about import model_info
from alerts import ATTACKS, SEVERITY_COLORS, section
from charts import BarList
from dashboard import StatCard
from store import CLASS_COLORS, human_bytes

FIELDS = ["time", "type", "confidence", "severity", "source", "destination",
          "port", "protocol", "packets", "bytes", "duration_s"]


def open_folder(path):
    path.mkdir(exist_ok=True)
    QDesktopServices.openUrl(QUrl.fromLocalFile(str(path)))


def clock(seconds):
    s = int(seconds)
    return f"{s // 3600}:{s % 3600 // 60:02d}:{s % 60:02d}"


def row_of(a):
    return [datetime.fromtimestamp(a["time"]).isoformat(sep=" ", timespec="seconds"),
            a["label"], f"{a['confidence']:.4f}", a.get("severity", ""),
            a["src"], a["dst"], a["dport"], a["proto"], a["packets"],
            a["bytes"], f"{a['duration']:.3f}"]


def write_csv(path, rows):
    with open(path, "w", newline="", encoding="utf-8") as file:
        writer = csv.writer(file)
        writer.writerow(FIELDS)
        writer.writerows(row_of(a) for a in rows)


class AlertLogger:
    """Appends every alert to logs/alerts_YYYYMMDD.csv while enabled."""

    def __init__(self, folder):
        self.folder = Path(folder)
        self.enabled = False
        self.file = self.writer = self.day = None

    def write(self, alert):
        if not self.enabled:
            return
        today = date.today()
        if self.file is None or today != self.day:
            self.start_file(today)
        self.writer.writerow(row_of(alert))

    def start_file(self, day):
        self.close()
        self.folder.mkdir(exist_ok=True)
        path = self.folder / f"alerts_{day:%Y%m%d}.csv"
        new = not path.exists() or path.stat().st_size == 0
        self.file = open(path, "a", newline="", encoding="utf-8")
        self.writer = csv.writer(self.file)
        if new:
            self.writer.writerow(FIELDS)
        self.day = day

    def flush(self):
        if self.file:
            self.file.flush()

    def close(self):
        if self.file:
            self.file.close()
        self.file = self.writer = None


def build_html(store):
    e = html.escape
    info = model_info()

    def table(headers, rows):
        head = "".join(f"<th>{e(h)}</th>" for h in headers)
        body = "".join("<tr>" + "".join(f"<td>{e(str(c))}</td>" for c in r)
                       + "</tr>" for r in rows)
        return f"<table><tr>{head}</tr>{body}</table>"

    started = (datetime.fromtimestamp(store.started).strftime("%Y-%m-%d %H:%M:%S")
               if store.started else "–")
    duration = clock(store.last_seen - store.started) if store.started else "–"
    summary = [("Session started", started), ("Duration", duration),
               ("Flows analysed", f"{store.flows:,}"),
               ("Traffic analysed", human_bytes(store.bytes)),
               ("Alerts", f"{store.alerts:,}"),
               ("Critical alerts", f"{store.critical:,}"),
               ("Low-confidence threshold", f"{store.low:.0%}"),
               ("Attack predictions ignored below", f"{store.ignore_below:.0%}")]
    total = store.alerts or 1
    by_type = [(n, f"{store.by_class.get(n, 0):,}",
                f"{store.by_class.get(n, 0) / total:.1%}") for n in ATTACKS]
    by_sev = [(n, f"{store.by_severity.get(n, 0):,}")
              for n in ("Critical", "High", "Medium", "Low")]
    sources = [(ip, f"{n:,}", f"{store.source_alerts.get(ip, 0):,}")
               for ip, n in store.sources.most_common(10)]
    latest = [(datetime.fromtimestamp(a["time"]).strftime("%H:%M:%S"),
               a["label"], f"{a['confidence']:.0%}", a["severity"],
               a["src"], a["dst"], a["dport"])
              for a in list(store.recent)[-100:][::-1]]

    return f"""<!doctype html><html><head><meta charset="utf-8">
<title>NIDS report</title><style>
body {{ font-family: Segoe UI, Arial, sans-serif; color: #111827;
       max-width: 900px; margin: 30px auto; padding: 0 16px; }}
h1 {{ margin-bottom: 0; }} h2 {{ margin-top: 30px; border-bottom: 1px solid #e5e7eb;
       padding-bottom: 4px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; }}
th, td {{ text-align: left; padding: 6px 10px; border-bottom: 1px solid #eef0f3; }}
th {{ color: #6b7280; font-weight: 600; }}
.note {{ color: #6b7280; font-size: 12px; }}
</style></head><body>
<h1>Network Intrusion Detection report</h1>
<p class="note">Generated {datetime.now():%Y-%m-%d %H:%M:%S}</p>
<h2>Session summary</h2>{table(["Item", "Value"], summary)}
<h2>Model</h2>
<p>Rare-class method: {e(str(info['method']))}. Classes: {e(', '.join(info['classes']))}.
Parameters: {info['params']:,}.</p>
<h2>Alerts by type</h2>{table(["Type", "Alerts", "Share"], by_type)}
<h2>Alerts by severity</h2>{table(["Severity", "Alerts"], by_sev)}
<h2>Top sources</h2>{table(["Source IP", "Flows", "Alerts"], sources)}
<h2>Latest alerts (up to 100)</h2>
{table(["Time", "Type", "Confidence", "Severity", "Source", "Destination", "Port"], latest)}
<p class="note">Detection only: the system logs flows and never blocks traffic.
The model was trained on 2017 lab captures (CICIDS2017), so alerts on modern
traffic should be verified before they are trusted.</p>
</body></html>"""


class ReportsPage(QWidget):
    def __init__(self, store, folder):
        super().__init__()
        self.store, self.folder = store, folder

        box = QVBoxLayout(self)
        box.setContentsMargins(0, 12, 0, 0)
        box.setSpacing(14)

        top = QHBoxLayout()
        top.setSpacing(14)
        self.cards = {}
        for title in ("Session Duration", "Flows Analysed", "Alerts",
                      "Critical Alerts"):
            card = StatCard(title)
            top.addWidget(card, 1)
            self.cards[title] = card
        box.addLayout(top)

        lower = QHBoxLayout()
        lower.setSpacing(14)

        breakdown = QWidget()
        breakdown.setObjectName("plain")
        columns = QHBoxLayout(breakdown)
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setSpacing(24)
        self.by_type = BarList(4, "No alerts yet")
        self.by_severity = BarList(4, "No alerts yet")
        for caption, widget in (("By attack type", self.by_type),
                                ("By severity", self.by_severity)):
            column = QVBoxLayout()
            label = QLabel(caption)
            label.setObjectName("muted")
            column.addWidget(label)
            column.addWidget(widget, 1)
            columns.addLayout(column, 1)
        lower.addWidget(section("Alert breakdown", breakdown), 3)

        export = QWidget()
        export.setObjectName("plain")
        ebox = QVBoxLayout(export)
        ebox.setContentsMargins(0, 0, 0, 0)
        ebox.setSpacing(10)
        for text, kind, style in (("Generate report (HTML)", "report", "primary"),
                                  ("Export alerts (CSV)", "alerts", "secondary"),
                                  ("Export recent flows (CSV)", "flows", "secondary")):
            button = QPushButton(text)
            button.setObjectName(style)
            button.clicked.connect(lambda _, k=kind: self.export(k))
            ebox.addWidget(button)
        folder_button = QPushButton("Open reports folder")
        folder_button.setObjectName("secondary")
        folder_button.clicked.connect(lambda: open_folder(self.folder))
        ebox.addWidget(folder_button)
        note = QLabel("Exports hold what is kept in memory: the latest 1,000 "
                      "alerts and 2,000 flows. Turn on auto-save in Settings to "
                      "keep every alert.")
        note.setObjectName("muted")
        note.setWordWrap(True)
        self.status = QLabel("")
        self.status.setObjectName("muted")
        self.status.setWordWrap(True)
        ebox.addWidget(note)
        ebox.addWidget(self.status)
        ebox.addStretch()
        lower.addWidget(section("Export", export), 2)

        box.addLayout(lower)
        box.addStretch(1)

    def export(self, kind):
        s = self.store
        rows = list(s.recent) if kind == "alerts" else list(s.log)
        if kind != "report" and not rows:
            self.status.setText("Nothing to export yet.")
            return
        ext = "html" if kind == "report" else "csv"
        pattern = "HTML files (*.html)" if ext == "html" else "CSV files (*.csv)"
        self.folder.mkdir(exist_ok=True)
        stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        path, _ = QFileDialog.getSaveFileName(
            self, "Save", str(self.folder / f"nids_{kind}_{stamp}.{ext}"), pattern)
        if not path:
            return
        try:
            if kind == "report":
                Path(path).write_text(build_html(s), encoding="utf-8")
                QDesktopServices.openUrl(QUrl.fromLocalFile(path))
            else:
                write_csv(path, rows)
        except OSError as error:
            self.status.setText(f"Could not save: {error}")
            return
        self.status.setText(f"Saved {path}")

    def refresh(self, store=None):
        s = self.store
        seconds = s.last_seen - s.started if s.started else 0
        values = {"Session Duration": clock(seconds),
                  "Flows Analysed": f"{s.flows:,}",
                  "Alerts": f"{s.alerts:,}",
                  "Critical Alerts": f"{s.critical:,}"}
        for title, text in values.items():
            self.cards[title].value.setText(text)

        total = s.alerts
        if total:
            self.by_type.set_items([
                (name, n, f"{n:,} · {n / total:.0%}", CLASS_COLORS[name])
                for name in ATTACKS if (n := s.by_class.get(name, 0)) or True])
            self.by_severity.set_items([
                (name, n, f"{n:,} · {n / total:.0%}", SEVERITY_COLORS[name])
                for name in ("Critical", "High", "Medium", "Low")
                if (n := s.by_severity.get(name, 0)) or True])
        else:
            self.by_type.set_items([])
            self.by_severity.set_items([])
