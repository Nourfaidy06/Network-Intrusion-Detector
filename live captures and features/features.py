from collections import defaultdict, deque
from statistics import mean, pstdev
from capture import capture

IDLE, MAX_AGE, CLOSE_WAIT, WINDOW = 15, 60, 1, 10  # seconds

FEATURES = [
    "duration", "fwd_packets", "bwd_packets", "fwd_bytes", "bwd_bytes",
    "size_mean", "size_std", "size_min", "size_max", "gap_mean", "gap_std",
    "syn", "ack", "fin", "rst", "psh", "is_tcp", "is_udp", "is_icmp",
    "recent_flows", "recent_ports",
]

class FlowTable:
    def __init__(self, on_flow):
        self.on_flow = on_flow
        self.flows = {}
        self.history = defaultdict(deque)
        self.last_check = 0

    def add(self, p):
        now = p["time"]
        if now - self.last_check >= 1:
            self.expire(now)
            self.last_check = now

        forward = (p["src"], p["sport"], p["dst"], p["dport"], p["proto"])
        backward = (p["dst"], p["dport"], p["src"], p["sport"], p["proto"])
        key = backward if backward in self.flows else forward
        flow = self.flows.get(key)

        if flow and (self.is_over(flow, now) or (flow["closed"] and p["flags"] == "S")):
            self.finish(key)
            flow = None
        if flow is None:
            key = forward
            flow = self.flows[key] = self.new_flow(p)

        is_forward = p["src"] == flow["src"]
        flow["packets"].append((now, p["length"], is_forward, p["flags"]))
        if "F" in p["flags"] or "R" in p["flags"]:
            flow["closed"] = True

    def new_flow(self, p):
        recent = self.history[p["src"]]
        recent.append((p["time"], p["dst"], p["dport"]))
        while p["time"] - recent[0][0] > WINDOW:
            recent.popleft()
        return {
            "src": p["src"], "dst": p["dst"], "dport": p["dport"],
            "proto": p["proto"], "packets": [], "closed": False,
            "recent_flows": len(recent),
            "recent_ports": len({(dst, port) for _, dst, port in recent}),
        }

    def is_over(self, flow, now):
        first, last = flow["packets"][0][0], flow["packets"][-1][0]
        return (now - last > IDLE or now - first >= MAX_AGE
                or (flow["closed"] and now - last > CLOSE_WAIT))

    def expire(self, now):
        for key in [k for k, f in self.flows.items() if self.is_over(f, now)]:
            self.finish(key)

    def flush(self):
        for key in list(self.flows):
            self.finish(key)

    def finish(self, key):
        flow = self.flows.pop(key)
        times, sizes, forward, flags = zip(*flow["packets"])
        gaps = [b - a for a, b in zip(times, times[1:])] or [0.0]
        values = [
            times[-1] - times[0],
            sum(forward), len(forward) - sum(forward),
            sum(s for s, f in zip(sizes, forward) if f),
            sum(s for s, f in zip(sizes, forward) if not f),
            mean(sizes), pstdev(sizes), min(sizes), max(sizes),
            mean(gaps), pstdev(gaps),
            *[sum(letter in f for f in flags) for letter in "SAFRP"],
            *[int(flow["proto"] == name) for name in ("TCP", "UDP", "ICMP")],
            flow["recent_flows"], flow["recent_ports"],
        ]
        self.on_flow(flow, dict(zip(FEATURES, values)))

def show(flow, features):
    print(flow["src"], "->", flow["dst"], flow["dport"], features)

if __name__ == "__main__":
    table = FlowTable(show)
    capture(table.add)  # runs until Ctrl+C
    table.flush()       # outputs the unfinished flows