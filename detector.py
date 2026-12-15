import sys
from pathlib import Path

import joblib
import numpy as np
import torch

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR / "live captures and features"))

from model import build_model

from datetime import datetime
from capture import capture
from features import FlowTable, FEATURES as CODE_FEATURES

saved = joblib.load(PROJECT_DIR / "preprocess.joblib")
scaler = saved["scaler"]
CLASSES = saved["classes"]
FEATURES = saved["features"]

assert CODE_FEATURES == FEATURES, "features.py changed since training. Rebuild the dataset and retrain."

model = build_model(len(FEATURES), len(CLASSES))
model.load_state_dict(torch.load(PROJECT_DIR / "model.pt", map_location="cpu"))
model.eval()

def classify(features):
    row = np.array([[features[name] for name in FEATURES]])
    x = scaler.transform(np.log1p(row))
    with torch.no_grad():
        scores = model(torch.tensor(x, dtype=torch.float32))
        probs = torch.softmax(scores, dim=1)[0]
    best = int(probs.argmax())
    return CLASSES[best], float(probs[best])

def on_flow(flow, features):
    label, confidence = classify(features)
    when = datetime.fromtimestamp(flow["packets"][0][0]).strftime("%H:%M:%S")
    tag = "ALERT" if label != "Benign" else "ok"
    print(f"{when} {tag:5} {label:10} {confidence:.2f}  "
          f"{flow['src']} -> {flow['dst']}:{flow['dport']}")

if __name__ == "__main__":
    pcap = sys.argv[1] if len(sys.argv) > 1 else None
    table = FlowTable(on_flow)
    capture(table.add, pcap=pcap)
    table.flush()
