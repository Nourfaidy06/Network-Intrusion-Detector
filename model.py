from torch import nn

def block(n_in, n_out):
    return nn.Sequential(
        nn.Linear(n_in, n_out),
        nn.BatchNorm1d(n_out),
        nn.ReLU(),
        nn.Dropout(0.3),
    )

def build_model(n_features, n_classes):
    return nn.Sequential(
        block(n_features, 128),
        block(128, 128),
        block(128, 64),
        nn.Linear(64, 32),
        nn.ReLU(),
        nn.Linear(32, n_classes),
    )
