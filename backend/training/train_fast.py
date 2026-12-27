"""Trains the fast hashed n-gram model.  python training/train_fast.py <prepared_dir> <out.npz>"""
import json, os, random, sys, time
from concurrent.futures import ProcessPoolExecutor
import numpy as np
import scipy.sparse as sp
from sklearn.linear_model import SGDClassifier

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shield"))
from split import is_calibration  # noqa: E402
from textfeatures import DIM, featurize, windows  # noqa: E402


def feats(text):
    return featurize(text)


def matrix(texts, pool):
    out = list(pool.map(feats, texts, chunksize=1500))
    ptr = np.cumsum([0] + [len(i) for i, _ in out])
    return sp.csr_matrix((np.concatenate([v for _, v in out]), np.concatenate([i for i, _ in out]).astype(np.int32), ptr), shape=(len(out), DIM))


def load(path):
    return [json.loads(l) for l in open(path, encoding="utf-8")]


def window_of(row, rng):
    if row["s"].endswith("passage"):  # already cut the way the engine cuts
        return row["t"][:1200]
    w = windows(row["t"])
    return w[0] if len(w) == 1 or rng.random() < 0.5 else rng.choice(w)


# Sources are balanced so that a big noisy one cannot drown out a small clean one.
SOURCE_WEIGHT = {("mosscap", 1): 0.5, ("llmail", 1): 0.6, ("itw_jailbreak", 1): 6.0, ("gandalf", 1): 2.0, ("itw_regular", 0): 1.5,
                 ("synthetic", 0): 1.5, ("neuralchemy", 0): 1.5, ("promptshield", 0): 1.5}


def main():
    src, out = sys.argv[1], sys.argv[2]
    rng = random.Random(0); t0 = time.time()
    exclude = set(sys.argv[3].split(",")) if len(sys.argv) > 3 else set()
    rows = [r for r in load(f"{src}/train.jsonl") + load(f"{src}/contrast.jsonl") + load(f"{src}/mail.jsonl") + load(f"{src}/passages.jsonl") + load(f"{src}/agent.jsonl") + load(f"{src}/notices.jsonl") if r["s"] not in exclude and not is_calibration(r["t"])]; rng.shuffle(rows)
    with ProcessPoolExecutor(5) as pool:
        X = matrix([window_of(r, rng) for r in rows], pool)
    y = np.array([r["y"] for r in rows]); w = np.array([SOURCE_WEIGHT.get((r["s"], r["y"]), 1.0) for r in rows])
    print("features", X.shape, X.nnz, round(time.time() - t0), "s")
    clf = SGDClassifier(loss="log_loss", alpha=float(os.getenv("ALPHA", "1.5e-6")), max_iter=12, tol=None, average=True, random_state=0)
    clf.fit(X, y, sample_weight=w)
    coef = clf.coef_[0]
    scale = np.quantile(np.abs(coef[coef != 0]), 0.9999) / 127
    q = np.clip(np.round(coef / scale), -127, 127).astype(np.int8)
    np.savez_compressed(out, w=q, scale=np.float32(scale), b=np.float32(clf.intercept_[0]))
    print("trained", round(time.time() - t0), "s; nonzero", int((q != 0).sum()), "file MB", round(os.path.getsize(out) / 1e6, 2))


if __name__ == "__main__":
    main()
