import sys
from pathlib import Path

import pandas as pd
import numpy as np
import joblib
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import f1_score, classification_report, confusion_matrix

PROJECT_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(PROJECT_DIR / "live captures and features"))

from features import FEATURES
import torch
from model import build_model
from torch import nn
import copy
from imblearn.over_sampling import SMOTE

df = pd.read_csv(PROJECT_DIR / "data" / "dataset.csv")
df=df.sort_values("start")
CLASSES = sorted(df["label"].unique())
numbers = {name : i for i, name in enumerate(CLASSES)}
df["y"]= df["label"].map(numbers)

print(numbers)
print(df["label"].value_counts())
groups = df.groupby(["capture", "label"])
position = groups.cumcount() / groups["y"].transform("size")

train = df[position < 0.70]
val = df[(position >= 0.70) & (position < 0.85)]
test = df[position >= 0.85]

print(len(train), len(val), len(test))

scaler = StandardScaler()

X_train = scaler.fit_transform(np.log1p(train[FEATURES].values))
X_val = scaler.transform(np.log1p(val[FEATURES].values))
X_test = scaler.transform(np.log1p(test[FEATURES].values))

print("NaNs in train:", np.isnan(X_train).sum())

y_train = train["y"].values
y_val = val["y"].values
y_test = test["y"].values

def predict(model, X):
    model.eval()
    with torch.no_grad():
        batches = torch.tensor(X, dtype=torch.float32).split(4096)
        return torch.cat([model(b).argmax(1) for b in batches]).numpy()

def fit(method):
    torch.manual_seed(42)
    X, y = X_train, y_train

    if method == "smote":
        counts = np.bincount(y, minlength=len(CLASSES))
        if counts.min() < 2:
            raise ValueError("SMOTE needs at least two training examples in every class.")
        target = {i: max(int(n), 5000) for i, n in enumerate(counts)}
        X, y = SMOTE(sampling_strategy=target, random_state=42,
                     k_neighbors=min(5, int(counts.min()) - 1)).fit_resample(X, y)

    X = torch.tensor(X, dtype=torch.float32)
    y = torch.tensor(y, dtype=torch.long)

    weights = None
    if method == "weighted":
        w = 1 / torch.sqrt(torch.bincount(y, minlength=len(CLASSES)).float())
        weights = w * len(w) / w.sum()

    model = build_model(len(FEATURES), len(CLASSES))
    optimiser = torch.optim.Adam(model.parameters(), lr=0.001)
    best_f1, best_state, waited = -1, None, 0

    for epoch in range(30):
        model.train()
        for idx in torch.randperm(len(y)).split(256):
            if len(idx) < 2:
                continue
            losses = nn.functional.cross_entropy(
                model(X[idx]), y[idx], weight=weights, reduction="none")
            if method == "focal":
                losses = (1 - torch.exp(-losses)) ** 2 * losses
            optimiser.zero_grad()
            losses.mean().backward()
            optimiser.step()

        score = f1_score(y_val, predict(model, X_val),
                         average="macro", zero_division=0)
        print(method, "epoch", epoch + 1, "val macro F1", round(score, 4))

        if score > best_f1:
            best_f1, best_state, waited = score, copy.deepcopy(model.state_dict()), 0
        else:
            waited += 1
            if waited == 5:
                print(method, "no improvement for 5 epochs, stopping.")
                break

    if best_state is None:
        raise ValueError("No best model was selected; check that the validation set is nonempty.")
    model.load_state_dict(best_state)
    return best_f1, model


results = {method: fit(method) for method in ["none", "weighted", "focal", "smote"]}
best = max(results, key=lambda method: results[method][0])
model = results[best][1]

print("\nValidation macro F1 per method:")
for method, (score, _) in results.items():
    print(" ", method, round(score, 4))
print("Best method:", best)

labels = list(range(len(CLASSES)))
guess = predict(model, X_test)

print(classification_report(y_test, guess, labels=labels,
                            target_names=CLASSES, digits=4, zero_division=0))
print(confusion_matrix(y_test, guess, labels=labels))

benign = numbers["Benign"]
is_benign = y_test == benign
if is_benign.any():
    false_alarms = ((guess != benign) & is_benign).sum() / is_benign.sum()
    print("False alarm rate on Benign:", round(float(false_alarms), 4))
else:
    print("False alarm rate on Benign: unavailable (no Benign test samples)")

torch.save(model.state_dict(), PROJECT_DIR / "model.pt")
joblib.dump({"scaler": scaler, "classes": CLASSES, "features": FEATURES , "method": best},
            PROJECT_DIR / "preprocess.joblib")

