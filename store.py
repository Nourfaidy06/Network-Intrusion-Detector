import time
from collections import Counter, deque

CLASS_COLORS = {"DoS": "#ef4444", "PortScan": "#eab308",
                "BruteForce": "#f97316", "Botnet": "#a855f7"}
SEVERITY = {"DoS": "Critical", "Botnet": "Critical",
            "BruteForce": "High", "PortScan": "Medium"}

BUCKET = 10          # seconds per point on the traffic chart
KEEP_BUCKETS = 720   # 2 hours of history
CAP = 20000          # most distinct sources or ports tracked


def human_bytes(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.2f} TB"


def severity(label, confidence, low):
    if confidence < low:
        return "Low"
    return SEVERITY.get(label, "Medium")


def bump(counter, key):
    if key in counter or len(counter) < CAP:
        counter[key] += 1


class Store:
    def __init__(self):
        self.generation = 0
        self.low = 0.80           # below this an alert is "Low" / "Suspicious"
        self.ignore_below = 0.0   # attack predictions below this count as Benign
        self.reset()

    def reset(self):
        self.generation += 1
        self.started = None
        self.last_seen = None
        self.flows = self.alerts = self.critical = 0
        self.bytes = self.active = 0
        self.by_class = Counter()
        self.by_severity = Counter()
        self.protocols = Counter()
        self.sources = Counter()
        self.source_alerts = Counter()
        self.ports = Counter()
        self.recent = deque(maxlen=1000)   # latest alerts
        self.log = deque(maxlen=2000)      # latest flows of any class
        self.buckets = {}                  # bucket -> [normal, suspicious, malicious]

    def add(self, flow):
        now = time.time()
        if self.started is None:
            self.started = now
        self.last_seen = now

        attack = flow["label"] != "Benign"
        if attack and flow["confidence"] < self.ignore_below:
            flow["was"] = flow["label"]
            flow["label"] = "Benign"
            attack = False
        flow["severity"] = (severity(flow["label"], flow["confidence"], self.low)
                            if attack else "None")

        self.flows += 1
        self.bytes += flow["bytes"]
        self.active = flow["active"]
        self.by_class[flow["label"]] += 1
        self.count_bucket(flow)
        bump(self.protocols, flow["proto"])
        bump(self.sources, flow["src"])
        bump(self.ports, flow["dport"])
        self.log.append(flow)

        if attack:
            self.alerts += 1
            self.by_severity[flow["severity"]] += 1
            bump(self.source_alerts, flow["src"])
            self.recent.append(flow)
            if flow["severity"] == "Critical":
                self.critical += 1

    def count_bucket(self, flow):
        if flow["label"] == "Benign":
            slot = 0
        elif flow["confidence"] < self.low:
            slot = 1
        else:
            slot = 2
        key = int(flow["time"] // BUCKET)
        self.buckets.setdefault(key, [0, 0, 0])[slot] += 1
        if len(self.buckets) > KEEP_BUCKETS:
            del self.buckets[min(self.buckets)]

    def series(self, n=60):
        if not self.buckets:
            return None
        end = max(self.buckets)
        keys = range(end - n + 1, end + 1)
        rows = [self.buckets.get(k, (0, 0, 0)) for k in keys]
        return {"start": keys[0] * BUCKET,
                "normal": [r[0] for r in rows],
                "suspicious": [r[1] for r in rows],
                "malicious": [r[2] for r in rows]}
