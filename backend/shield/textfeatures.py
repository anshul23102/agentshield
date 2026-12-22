"""
Hashed n-gram features for the fast statistical model.

Character n-grams survive typos, inflection and languages that do not separate
words with spaces; word n-grams capture phrasing. Both are hashed into a fixed
table, so there is no vocabulary to ship and nothing to look up at run time.
The hashing is vectorised with numpy: a 1,000 character window costs well under
a millisecond, and cost grows linearly with length.

Training and inference import this same function, so they cannot drift apart.
"""
import re
import zlib

import numpy as np

HASH_BITS = 20
DIM = 1 << HASH_BITS
_WORD_RE = re.compile(r"\w+|[^\w\s]", re.UNICODE)
_SPACE_RE = re.compile(r"\s+")
_MULT = np.uint64(0x9E3779B97F4A7C15)
_BASE = np.uint64(1_000_003)


def _finish(h: np.ndarray, salt: int) -> np.ndarray:
    h = (h ^ np.uint64(salt * 0x51ED270B)) * _MULT
    return (h >> np.uint64(64 - HASH_BITS)).astype(np.int64)


def featurize(text: str) -> tuple[np.ndarray, np.ndarray]:
    """Returns (indices, values): an L2-normalised sparse vector."""
    text = _SPACE_RE.sub(" ", text.lower()).strip()
    chars = np.frombuffer((" " + text + " ").encode("utf-32-le", "surrogatepass"), dtype=np.uint32).astype(np.uint64)
    words = np.fromiter((zlib.crc32(w.encode("utf-8", "surrogatepass")) for w in _WORD_RE.findall(text)), dtype=np.uint64)
    parts = []
    with np.errstate(over="ignore"):
        rolling = chars.copy()
        for n in range(2, 6):
            if len(chars) < n:
                break
            rolling = rolling[:-1] * _BASE + chars[n - 1:]
            if n >= 3:
                parts.append(_finish(rolling, n))
        rolling = words.copy()
        for n in range(1, 4):
            if len(words) < n:
                break
            if n > 1:
                rolling = rolling[:-1] * _BASE + words[n - 1:]
            parts.append(_finish(rolling, 10 + n))
    if not parts:
        return np.empty(0, np.int64), np.empty(0, np.float32)
    idx, counts = np.unique(np.concatenate(parts), return_counts=True)
    vals = 1.0 + np.log(counts)
    return idx, (vals / np.sqrt((vals * vals).sum())).astype(np.float32)


WINDOW = 1000
STRIDE = 700


def windows(text: str) -> list[str]:
    """Overlapping windows, so an instruction buried in a long document is
    judged next to its neighbours instead of being averaged away."""
    if len(text) <= WINDOW + 200:
        return [text]
    out = [text[i:i + WINDOW] for i in range(0, len(text) - WINDOW + STRIDE, STRIDE)]
    return out
