import sys
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
import torch
from sklearn.metrics import classification_report, confusion_matrix

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR / "live captures and features"))
from model import build_model

saved = joblib.load(PROJECT_DIR / "preprocess.joblib")
scaler, CLASSES, FEATURES = saved["scaler"], saved["classes"], saved["features"]
print("Method used:", saved.get("method", "not recorded"))

df = pd.read_csv(PROJECT_DIR / "data" / "dataset.csv").sort_values("start")
numbers = {name: i for i, name in enumerate(CLASSES)}
df["y"] = df["label"].map(numbers)

groups = df.groupby(["capture", "label"])
position = groups.cumcount() / groups["y"].transform("size")
test = df[position >= 0.85]

X_test = scaler.transform(np.log1p(test[FEATURES].values))
y_test = test["y"].values

model = build_model(len(FEATURES), len(CLASSES))
model.load_state_dict(torch.load(PROJECT_DIR / "model.pt", map_location="cpu"))
model.eval()

with torch.no_grad():
    batches = torch.tensor(X_test, dtype=torch.float32).split(4096)
    guess = torch.cat([model(b).argmax(1) for b in batches]).numpy()

labels = list(range(len(CLASSES)))
print(classification_report(y_test, guess, labels=labels,
                            target_names=CLASSES, digits=4, zero_division=0))
print(confusion_matrix(y_test, guess, labels=labels))

benign = numbers["Benign"]
is_benign = y_test == benign
print("False alarm rate on Benign:",
      round(float(((guess != benign) & is_benign).sum() / is_benign.sum()), 4))