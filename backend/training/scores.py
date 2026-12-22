"""Shared scoring helpers for calibration and evaluation of the fast model."""
import json, os, sys
import numpy as np
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shield"))
from split import is_calibration  # noqa: E402
from textfeatures import featurize, windows  # noqa: E402


class Fast:
    def __init__(self, path):
        z = np.load(path); self.w = z["w"].astype(np.float32) * float(z["scale"]); self.b = float(z["b"])

    def __call__(self, text):
        best = -99.0
        for w in windows(text):
            i, v = featurize(w); best = max(best, float(self.w[i] @ v) + self.b)
        return best


def rows(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]


def auc(pos, neg):
    allv = np.concatenate([pos, neg]); r = allv.argsort().argsort() + 1
    return (r[:len(pos)].sum() - len(pos) * (len(pos) + 1) / 2) / (len(pos) * len(neg))
