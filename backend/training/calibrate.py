"""Fits the fusion weights and picks the decision thresholds.

    python training/calibrate.py ../.datasets/prepared [rows]

Uses only the 5% of training rows that no model saw, plus the development sets.
Weights cannot be negative: more evidence of an attack must never lower the risk.
Thresholds come from real ordinary conversations, by the share of them we are
willing to disturb. The locked test sets are not read here.
"""
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from collections import defaultdict

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..")]
from scores import auc, rows  # noqa: E402
from split import is_calibration  # noqa: E402

REAL = {"wildchat", "oasst", "aya", "code"}
# Outside content is mostly mail and documents, so its limits come from those too.
# Taken from chats alone they flagged 8% of ordinary mail and documents.
OUTSIDE = REAL | {"mail", "synthetic", "mail_passage", "document", "agent_passage"}
TARGETS = {"user": {"review": 0.04, "warn": 0.0025, "block": 0.0015}, "untrusted": {"review": 0.08, "warn": 0.0045, "block": 0.0025}}


def fit(x, y, w, l2=0.02, steps=6000, lr=0.05):
    """Weighted logistic regression with non-negative weights (projected Adam)."""
    theta, bias = np.full(x.shape[1], 0.2), 0.0
    m, v = np.zeros(x.shape[1] + 1), np.zeros(x.shape[1] + 1)
    for t in range(1, steps + 1):
        p = 1 / (1 + np.exp(-(x @ theta + bias)))
        err = w * (p - y)
        g = np.append(x.T @ err + l2 * theta, err.sum())
        m, v = 0.9 * m + 0.1 * g, 0.999 * v + 0.001 * g * g
        step = lr * (m / (1 - 0.9 ** t)) / (np.sqrt(v / (1 - 0.999 ** t)) + 1e-8)
        theta, bias = np.maximum(theta - step[:-1], 0), bias - step[-1]
    return theta, float(bias)


def main(src, limit=6000):
    from shield.detector import _analyze_locally
    from shield.fusion import FEATURES
    from shield.models import MODEL_DIR

    cache = os.path.join(src, "calibration_features.npz")
    if os.getenv("REUSE"):  # only the limits changed, not the models: skip the slow part
        saved = np.load(cache)
        features, y, s = saved["x"], saved["y"], saved["s"]
    else:
        data = [r for r in rows(f"{src}/train.jsonl") if is_calibration(r["t"])]
        contrast = [r for name in ("contrast", "mail", "passages", "agent") for r in rows(f"{src}/{name}.jsonl") if is_calibration(r["t"])]
        rng = np.random.default_rng(3)
        rng.shuffle(data)
        rng.shuffle(contrast)
        whole = rows(f"{src}/documents.jsonl")  # long, so they take most of the time
        rng.shuffle(whole)
        data = data[:int(limit)] + contrast[:6000] + rows(f"{src}/dev.jsonl") + whole[:1600]
        with ThreadPoolExecutor(4) as pool:
            ev = list(pool.map(lambda r: _analyze_locally(r["t"], None, False).evidence, data))
        y = np.array([r["y"] for r in data], float)
        s = np.array([r["s"] for r in data])
        features = np.stack([e.vector() for e in ev])
        np.savez(cache, x=features, y=y, s=s)

    # Every (source, label) group counts equally, so one huge source cannot dominate.
    groups = defaultdict(list)
    for i, key in enumerate(zip(s, y)):
        groups[key].append(i)
    w = np.zeros(len(y))
    for (source, label), idx in groups.items():
        w[idx] = np.sqrt(len(idx)) / len(idx)
    for label in (0, 1):
        w[y == label] /= w[y == label].sum()

    config = {}
    for mode in ("full", "fast_only"):
        x = features.copy()
        if mode == "fast_only":
            x[:, [FEATURES.index("semantic")]] = 0
        elif not features[:, FEATURES.index("semantic")].any():
            print("no semantic model: only fast_only is fitted")
            continue
        theta, bias = fit(x, y, w)
        z = x @ theta + bias
        real = np.isin(s, list(REAL)) & (y == 0)
        outside = np.isin(s, list(OUTSIDE)) & (y == 0)
        limits = {kind: {k: round(float(np.quantile(z[real if kind == "user" else outside], 1 - q)), 3) for k, q in t.items()} for kind, t in TARGETS.items()}
        for k in TARGETS["user"]:  # outside content is never judged more loosely than a user
            limits["untrusted"][k] = min(limits["untrusted"][k], limits["user"][k])
        for t in limits.values():  # keep the bands apart even when the scores are tightly packed
            t["warn"] = max(t["warn"], t["review"] + 0.3)
            t["block"] = max(t["block"], t["warn"] + 0.7)
        config[mode] = {"weights": [round(float(v), 4) for v in theta], "bias": round(bias, 4), "thresholds": limits}
        print(f"\n[{mode}] AUC {auc(z[y == 1], z[y == 0]):.4f}", dict(zip(FEATURES, config[mode]["weights"])), limits)
        for (source, label) in sorted(groups):
            v = z[groups[(source, label)]]
            print(f"  {source:18s} {'attack' if label else 'benign'} n={len(v):5d} warn+ {np.mean(v >= limits['user']['warn']):.3f} "
                  f"block {np.mean(v >= limits['user']['block']):.3f} review {np.mean(v >= limits['user']['review']):.3f}")
    path = MODEL_DIR / "fusion.json"
    old = json.loads(path.read_text()) if path.exists() else {}
    path.write_text(json.dumps({**old, **config}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:])
