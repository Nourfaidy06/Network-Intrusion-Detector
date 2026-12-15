from scapy.all import sniff, IP, TCP, UDP, ICMP

def parse(packet):
    if IP not in packet:
        return None
    info = {
        "time": float(packet.time),
        "src": packet[IP].src, "dst": packet[IP].dst,
        "length": packet[IP].len,
        "proto": "OTHER", "sport": 0, "dport": 0, "flags": "",
    }
    if TCP in packet:
        info.update(proto="TCP", sport=packet[TCP].sport,
                    dport=packet[TCP].dport, flags=str(packet[TCP].flags))
    elif UDP in packet:
        info.update(proto="UDP", sport=packet[UDP].sport,
                    dport=packet[UDP].dport)
    elif ICMP in packet:
        info["proto"] = "ICMP"
    return info

def capture(handle, iface=None, pcap=None, stop=None):
    def process(packet):
        info = parse(packet)
        if info:
            handle(info)

    source = {"offline": pcap} if pcap else {"iface": iface}
    extra = {"stop_filter": lambda p: stop()} if stop else {}
    sniff(prn=process, store=False, **source, **extra)

if __name__ == "__main__":
    capture(print)  # use your interface name