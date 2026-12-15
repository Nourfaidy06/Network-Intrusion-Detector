import sys
from pathlib import Path

from PySide6.QtCore import QThread, Signal

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR / "live captures and features"))

from capture import capture
from features import FlowTable
from detector import classify


class Worker(QThread):
    flow_done = Signal(object)

    def __init__(self, pcap=None, iface=None):
        super().__init__()
        self.pcap = pcap
        self.iface = iface
        self.stopping = False

    def run(self):
        def on_flow(flow, features):
            label, confidence = classify(features)
            self.flow_done.emit({
                "time": flow["packets"][0][0],
                "label": label,
                "confidence": confidence,
                "src": flow["src"],
                "dst": flow["dst"],
                "dport": int(flow["dport"]),
                "proto": flow["proto"],
                "packets": int(features["fwd_packets"] + features["bwd_packets"]),
                "bytes": features["fwd_bytes"] + features["bwd_bytes"],
                "duration": features["duration"],
                "active": len(table.flows),
            })

        table = FlowTable(on_flow)
        capture(table.add, iface=self.iface, pcap=self.pcap,
                stop=lambda: self.stopping)
        table.flush()

    def stop(self):
        self.stopping = True
