from PySide6.QtWidgets import (QFrame, QGridLayout, QHBoxLayout, QLabel,
                               QScrollArea, QVBoxLayout, QWidget)

from alerts import section

VERSION = "1.0.0"

STEPS = [
    ("1  Capture", "Scapy reads packets from a network adapter or a .pcap file."),
    ("2  Group into flows", "Packets of one conversation are joined into a flow, "
                            "which ends after silence, a FIN/RST, or 60 seconds."),
    ("3  Extract features", "Each flow becomes 21 numbers: sizes, timing, TCP "
                            "flags, and how many connections the source opened "
                            "recently."),
    ("4  Classify", "A neural network scores every flow and picks the most "
                    "likely class, with a confidence."),
    ("5  Alert", "Attack classes appear on the dashboard with a severity. "
                 "Everything is logged; nothing is blocked."),
]

LIMITS = [
    "Trained on 2017 lab captures (CICIDS2017). Modern traffic such as QUIC, "
    "CDNs and cloud sync can trigger false alarms, especially PortScan.",
    "Detection only. The app never blocks or changes traffic.",
    "A flow is classified after it ends, so alerts can arrive up to about "
    "15 seconds late.",
    "Live capture needs Npcap and administrator rights.",
    "Only monitor and test networks you own or are authorised to use.",
]


def model_info():
    try:
        import detector  # already loaded by the splash screen
        return {"method": detector.saved.get("method", "not recorded"),
                "classes": list(detector.CLASSES),
                "features": list(detector.FEATURES),
                "params": sum(p.numel() for p in detector.model.parameters())}
    except Exception:
        return {"method": "unknown", "classes": [], "features": [], "params": 0}


def wrapped(text, muted=False):
    label = QLabel(text)
    label.setWordWrap(True)
    if muted:
        label.setObjectName("muted")
    return label


def plain(layout_class):
    widget = QWidget()
    widget.setObjectName("plain")
    layout = layout_class(widget)
    layout.setContentsMargins(0, 0, 0, 0)
    return widget, layout


class AboutPage(QScrollArea):
    def __init__(self):
        super().__init__()
        info = model_info()
        self.setWidgetResizable(True)
        inner = QWidget()
        self.setWidget(inner)
        box = QVBoxLayout(inner)
        box.setContentsMargins(0, 12, 12, 12)
        box.setSpacing(14)

        hero = QFrame()
        hero.setObjectName("card")
        hbox = QVBoxLayout(hero)
        hbox.setContentsMargins(24, 20, 24, 20)
        title = QLabel("NIDS")
        title.setObjectName("heroTitle")
        hbox.addWidget(title)
        hbox.addWidget(QLabel("Network Intrusion Detection System"))
        hbox.addWidget(wrapped(
            f"Version {VERSION}. Watches network traffic in near real time and "
            "uses a deep neural network to flag brute force, DoS, port scan and "
            "botnet activity, with extra handling for rare attack classes.", True))
        box.addWidget(hero)

        body, steps = plain(QHBoxLayout)
        steps.setSpacing(18)
        for name, text in STEPS:
            column = QVBoxLayout()
            head = QLabel(name)
            head.setStyleSheet("font-weight: bold;")
            column.addWidget(head)
            column.addWidget(wrapped(text, True))
            column.addStretch()
            steps.addLayout(column, 1)
        box.addWidget(section("How it works", body))

        body, grid = plain(QGridLayout)
        grid.setHorizontalSpacing(24)
        grid.setVerticalSpacing(10)
        grid.setColumnStretch(1, 1)
        classes = info["classes"]
        layers = (f"{len(info['features'])} → 128 → 128 → 64 → 32 → {len(classes)}"
                  if classes else "not available")
        facts = [
            ("Type", "Deep feedforward network (MLP) with batch norm and dropout"),
            ("Layers", layers),
            ("Parameters", f"{info['params']:,}"),
            ("Rare-class method", str(info["method"])),
            ("Classes", ", ".join(classes) or "not available"),
            ("Training data", "CICIDS2017 packet captures (Tuesday, Wednesday, "
                              "Friday), converted to flows by this app's own "
                              "feature code"),
            ("Features", ", ".join(info["features"]) or "not available"),
        ]
        for row, (key, value) in enumerate(facts):
            label = QLabel(key)
            label.setObjectName("muted")
            grid.addWidget(label, row, 0)
            grid.addWidget(wrapped(value), row, 1)
        box.addWidget(section("Model", body))

        box.addWidget(section("Limitations", wrapped(
            "\n".join("•  " + item for item in LIMITS))))

        box.addWidget(section("Credits", wrapped(
            "Dataset: CICIDS2017, Canadian Institute for Cybersecurity, "
            "University of New Brunswick (Sharafaldin, Lashkari and Ghorbani, "
            "ICISSP 2018).\n"
            "Built with PySide6, PyTorch, Scapy, scikit-learn, imbalanced-learn "
            "and psutil."), ))
        box.addStretch(1)

    def refresh(self, store=None):
        pass
