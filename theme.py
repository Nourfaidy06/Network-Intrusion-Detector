from string import Template

from PySide6.QtGui import QColor

PALETTES = {
    "dark": dict(bg="#0b0f1a", sidebar="#0d1220", panel="#111827",
                 border="#1f2937", line="#1a2236", text="#e5e7eb",
                 muted="#9ca3af", faint="#6b7280", hover="#151c2e",
                 select="#1a2236", nav_on="#1e2547", track="#1f2937",
                 accent="#2563eb", accent_hover="#1d4ed8", scroll="#374151",
                 disabled="#1f2937"),
    "light": dict(bg="#f3f4f6", sidebar="#ffffff", panel="#ffffff",
                  border="#e5e7eb", line="#eef0f3", text="#111827",
                  muted="#6b7280", faint="#9ca3af", hover="#f3f4f6",
                  select="#e8eefc", nav_on="#e0e7ff", track="#e5e7eb",
                  accent="#2563eb", accent_hover="#1d4ed8", scroll="#cbd5e1",
                  disabled="#e5e7eb"),
}

name = "dark"


def set_theme(value):
    global name
    name = value if value in PALETTES else "dark"


def css(key):
    return PALETTES[name][key]


def color(key):
    return QColor(PALETTES[name][key])


STYLE = Template("""
QWidget { background: $bg; color: $text; font-size: 13px; }
QLabel, QCheckBox, QSlider { background: transparent; }
QScrollArea { border: none; }
#sidebar { background: $sidebar; border-right: 1px solid $border; }
#logo { font-size: 20px; font-weight: bold; padding: 18px 12px; }
#title { font-size: 22px; font-weight: bold; }
#nav { text-align: left; padding: 10px 14px; border: none;
       border-radius: 8px; color: $muted; background: transparent; }
#nav:hover { background: $hover; }
#nav:checked { background: $nav_on; color: $text; }
#primary { background: $accent; color: white; border: none;
           border-radius: 8px; padding: 9px 16px; font-weight: bold; }
#primary:hover { background: $accent_hover; }
#primary:disabled { background: $disabled; color: $faint; }
#secondary { background: $panel; border: 1px solid $border;
             border-radius: 8px; padding: 9px 16px; }
#secondary:hover { background: $hover; }
#secondary:disabled { color: $faint; }
#card { background: $panel; border: 1px solid $border; border-radius: 12px; }
#cardTitle { color: $muted; font-size: 12px; }
#cardValue { font-size: 26px; font-weight: bold; }
#sectionTitle { font-size: 15px; font-weight: bold; }
#heroTitle { font-size: 26px; font-weight: bold; }
#muted { color: $muted; }
#plain { background: transparent; }
#meterValue { font-weight: bold; }
QTableView { background: $panel; border: none; }
QHeaderView { background: $panel; }
QHeaderView::section { background: $panel; color: $muted; border: none;
    border-bottom: 1px solid $border; padding: 8px 10px; font-weight: normal; }
QComboBox { background: $panel; border: 1px solid $border;
    border-radius: 8px; padding: 7px 12px; min-width: 130px; }
QComboBox QAbstractItemView { background: $panel; color: $text;
    selection-background-color: $nav_on; border: 1px solid $border; }
QLineEdit { background: $panel; border: 1px solid $border;
    border-radius: 8px; padding: 8px 12px; }
QLineEdit:focus { border: 1px solid $accent; }
QCheckBox::indicator { width: 18px; height: 18px; border-radius: 5px;
    border: 1px solid $faint; background: $panel; }
QCheckBox::indicator:checked { background: $accent; border: 1px solid $accent; }
QSlider::groove:horizontal { height: 6px; background: $track; border-radius: 3px; }
QSlider::sub-page:horizontal { background: $accent; border-radius: 3px; }
QSlider::handle:horizontal { background: $accent; width: 16px;
    margin: -5px 0; border-radius: 8px; }
QScrollBar:vertical { background: $panel; width: 10px; }
QScrollBar::handle:vertical { background: $scroll; border-radius: 5px;
    min-height: 30px; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QProgressBar { background: $track; border: none; border-radius: 3px; }
QToolTip { background: $panel; color: $text; border: 1px solid $border;
    padding: 4px; }
""")


def stylesheet():
    return STYLE.safe_substitute(PALETTES[name])
