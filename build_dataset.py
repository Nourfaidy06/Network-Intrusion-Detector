import csv
import json
from concurrent.futures import ProcessPoolExecutor, as_completed
from datetime import datetime, timezone
from pathlib import Path
import shutil
import sys


PROJECT_DIR = Path(__file__).resolve().parent
DATA_DIR = PROJECT_DIR / "data"
PARTS_DIR = DATA_DIR / "dataset_parts"
PARTS = ["ftp", "ssh", "dos", "botnet", "portscan", "ddos"]
BUILD_VERSION = 1

FIREWALL, C2, WEB = "172.16.0.1", "205.174.165.73", "192.168.10.50"
BOTS = {"192.168.10." + n for n in ("5", "8", "9", "14", "15")}


def utc(day, clock):
    text = f"2017-07-0{day} {clock}"
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc).timestamp()


def window(day, start, end):
    return utc(day, start), utc(day, end) + 59


ATTACKS = [  # label, target port (None = any), time window
    ("BruteForce", 21, window(4, "12:20", "13:20")),
    ("BruteForce", 22, window(4, "17:00", "18:00")),
    ("DoS", 80, window(5, "12:47", "14:23")),
    ("PortScan", None, window(7, "16:55", "18:29")),
    ("DoS", 80, window(7, "18:56", "19:16")),
]
BOT_TIME = window(7, "13:02", "14:02")


def label(flow):
    ends = {flow["src"], flow["dst"]}
    start = flow["packets"][0][0]
    if not ends & {FIREWALL, C2}:
        return "Benign"
    if C2 in ends and ends & BOTS and BOT_TIME[0] <= start <= BOT_TIME[1]:
        return "Botnet"
    for name, port, (begin, end) in ATTACKS:
        if (flow["src"] == FIREWALL and flow["dst"] == WEB
                and port in (None, flow["dport"]) and begin <= start <= end):
            return name
    return None  # unclear, so leave it out


def part_paths(part):
    return PARTS_DIR / f"{part}.csv", PARTS_DIR / f"{part}.json"


def cached_part_is_current(part, pcap_path, csv_path, metadata_path, fields):
    if not csv_path.exists() or not metadata_path.exists():
        return False
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
        stat = pcap_path.stat()
        with csv_path.open(newline="", encoding="utf-8") as file:
            header = next(csv.reader(file), None)
        return (
            metadata == {
                "version": BUILD_VERSION,
                "pcap_size": stat.st_size,
                "pcap_mtime_ns": stat.st_mtime_ns,
            }
            and header == fields
        )
    except (OSError, ValueError, StopIteration):
        return False


def process_capture(part):
    """Build one capture's CSV. This top-level worker is Windows-spawn safe."""
    capture_dir = str(PROJECT_DIR / "live captures and features")
    if capture_dir not in sys.path:
        sys.path.insert(0, capture_dir)

    from capture import capture
    from features import FEATURES, FlowTable

    fields = FEATURES + ["start", "source", "capture", "label"]
    pcap_path = DATA_DIR / f"{part}.pcap"
    csv_path, metadata_path = part_paths(part)
    temp_csv = csv_path.with_suffix(".csv.tmp")
    temp_metadata = metadata_path.with_suffix(".json.tmp")

    if cached_part_is_current(part, pcap_path, csv_path, metadata_path, fields):
        with csv_path.open(newline="", encoding="utf-8") as file:
            rows = max(sum(1 for _ in file) - 1, 0)
        return part, rows, True

    count = 0
    with temp_csv.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fields)
        writer.writeheader()

        def save(flow, features):
            name = label(flow)
            if name:
                writer.writerow({**features, "start": flow["packets"][0][0],
                                 "source": flow["src"], "capture": part,
                                 "label": name})

        table = FlowTable(save)

        def handle_packet(packet):
            nonlocal count
            count += 1
            table.add(packet)
            if count % 1_000_000 == 0:
                print(f"{part}: {count:,} packets processed", flush=True)

        capture(handle_packet, pcap=str(pcap_path))
        table.flush()

    # Publish a part only after its PCAP has been read and all flows flushed.
    temp_csv.replace(csv_path)
    stat = pcap_path.stat()
    temp_metadata.write_text(json.dumps({
        "version": BUILD_VERSION,
        "pcap_size": stat.st_size,
        "pcap_mtime_ns": stat.st_mtime_ns,
    }), encoding="utf-8")
    temp_metadata.replace(metadata_path)

    with csv_path.open(newline="", encoding="utf-8") as file:
        rows = max(sum(1 for _ in file) - 1, 0)
    return part, rows, False


def combine_parts():
    output_path = DATA_DIR / "dataset.csv"
    temp_output = output_path.with_suffix(".csv.tmp")
    with temp_output.open("w", newline="", encoding="utf-8") as output:
        for index, part in enumerate(PARTS):
            csv_path, _ = part_paths(part)
            with csv_path.open("r", newline="", encoding="utf-8") as source:
                if index == 0:
                    shutil.copyfileobj(source, output)
                else:
                    next(source, None)  # omit this part's header
                    shutil.copyfileobj(source, output)
    temp_output.replace(output_path)


def main():
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    PARTS_DIR.mkdir(parents=True, exist_ok=True)
    capture_dir = str(PROJECT_DIR / "live captures and features")
    if capture_dir not in sys.path:
        sys.path.insert(0, capture_dir)
    from features import FEATURES

    fields = FEATURES + ["start", "source", "capture", "label"]
    missing = [part for part in PARTS if not (DATA_DIR / f"{part}.pcap").is_file()]
    if missing:
        raise FileNotFoundError("Missing PCAP file(s): " + ", ".join(missing))

    print("Processing up to 3 PCAPs at a time.", flush=True)
    with ProcessPoolExecutor(max_workers=3) as pool:
        futures = {}
        for part in PARTS:
            futures[pool.submit(process_capture, part)] = part

        for future in as_completed(futures):
            part, rows, reused = future.result()
            status = "reused" if reused else "finished"
            print(f"{part}: {status}, {rows:,} rows", flush=True)

    combine_parts()
    print(f"Combined dataset written to {DATA_DIR / 'dataset.csv'}", flush=True)
    print("Done", flush=True)


if __name__ == "__main__":
    main()
