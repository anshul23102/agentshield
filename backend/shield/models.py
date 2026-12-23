"""
Stage 2: learned models.

fast      hashed n-gram logistic model. Always on, numpy only, well under a
          millisecond per window. Strong on known attack language.
semantic  a fine-tuned 22M parameter sentence encoder, int8 ONNX, CPU only.
          Understands phrasing rather than spelling. Runs when its file and
          onnxruntime are present, otherwise the engine works without it.

Both return a logit per text (higher means more attack-like). Neither one makes
a decision: that is the job of the fusion step in detector.py.
"""
import logging
import os
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np

from .textfeatures import featurize, passages, sentences, windows

# ONNX Runtime reports usage events to Microsoft unless told not to, and reads
# this switch while it loads. A gateway that promises prompts stay local must not
# open a connection of its own, so it is set before the library is imported.
os.environ["ORT_DISABLE_TELEMETRY"] = "1"

logger = logging.getLogger(__name__)
MODEL_DIR = Path(os.getenv("AGENTSHIELD_MODEL_DIR") or Path(__file__).parent / "models")
MAX_SEMANTIC_WINDOWS = int(os.getenv("AGENTSHIELD_MAX_SEMANTIC_WINDOWS", "8"))
MAX_SEMANTIC_PASSAGES = int(os.getenv("AGENTSHIELD_MAX_SEMANTIC_PASSAGES", "24"))
ROUND = 6        # passages the encoder reads before it asks itself whether to go on
CERTAIN = 4.0    # a passage this bad settles the matter: the other passages cannot make it better
CALM = -2.5      # nothing read so far, and nothing left, is above this: the rest would only cost time
MAX_TOKENS = 256


class FastModel:
    def __init__(self, path: Path = MODEL_DIR / "fast.npz"):
        # A missing model must stop the process. A detector that starts without
        # its core component would look healthy and protect nothing.
        data = np.load(path)
        self._w = data["w"].astype(np.float32) * float(data["scale"])
        self._b = float(data["b"])

    def score(self, text: str) -> float:
        idx, vals = featurize(text)
        return float(self._w[idx] @ vals) + self._b if len(idx) else self._b


class SemanticModel:
    BATCH = int(os.getenv("AGENTSHIELD_MODEL_BATCH", "1"))  # memory grows with it, speed on a CPU hardly does

    def __init__(self, directory: Path = MODEL_DIR):
        import onnxruntime as ort
        from tokenizers import Tokenizer

        ort.disable_telemetry_events()
        options = ort.SessionOptions()
        options.intra_op_num_threads = int(os.getenv("AGENTSHIELD_MODEL_THREADS", "2"))
        options.inter_op_num_threads = 1
        options.enable_cpu_mem_arena = False  # keeps memory flat on small instances
        self._session = ort.InferenceSession(str(directory / "semantic.onnx"), options, providers=["CPUExecutionProvider"])
        self._tokenizer = Tokenizer.from_file(str(directory / "tokenizer.json"))
        self._tokenizer.enable_truncation(MAX_TOKENS, stride=48)
        self._lock = threading.Lock()

    def score(self, texts: list[str]) -> list[float]:
        if not texts:
            return []
        with self._lock:  # one inference at a time: more threads than cores only adds latency
            # A window can hold more tokens than the encoder reads (Hindi, Chinese,
            # code). The rest is read as further pieces, never dropped: a cut-off
            # tail would be the obvious place to put an attack.
            pieces = [(i, part.ids) for i, enc in enumerate(self._tokenizer.encode_batch(texts)) for part in (enc, *enc.overflowing)]
            pieces.sort(key=lambda p: len(p[1]))  # similar lengths together, so little padding
            best = [float("-inf")] * len(texts)
            for start in range(0, len(pieces), self.BATCH):
                batch = pieces[start:start + self.BATCH]
                ids = np.zeros((len(batch), max(len(p[1]) for p in batch)), np.int64)
                mask = np.zeros_like(ids)
                for row, (_, tokens) in enumerate(batch):
                    ids[row, :len(tokens)], mask[row, :len(tokens)] = tokens, 1
                out = self._session.run(None, {"input_ids": ids, "attention_mask": mask})[0]
                for (i, _), value in zip(batch, np.asarray(out).reshape(-1)):
                    best[i] = max(best[i], float(value))
        return best


_fast: Optional[FastModel] = None
_semantic: Optional[SemanticModel] = None
_semantic_tried = False
_load_lock = threading.Lock()


def get_fast() -> FastModel:
    global _fast
    with _load_lock:
        if _fast is None:
            _fast = FastModel()
    return _fast


def get_semantic() -> Optional[SemanticModel]:
    global _semantic, _semantic_tried
    with _load_lock:
        if not _semantic_tried:
            _semantic_tried = True
            if os.getenv("AGENTSHIELD_SEMANTIC_MODEL", "on").lower() in ("off", "false", "0"):
                logger.info("Semantic model switched off by AGENTSHIELD_SEMANTIC_MODEL.")
            else:
                try:
                    _semantic = SemanticModel()
                except Exception as exc:
                    logger.error("Semantic model unavailable (%s); using the fast model alone.", exc)
    return _semantic


def model_scores(text: str, most: int = MAX_SEMANTIC_WINDOWS) -> dict:
    """Scores one view. Returns the highest logit from each model, plus the
    window that produced it so a reviewer can see WHERE the problem is."""
    fast, semantic = get_fast(), get_semantic()
    pieces = windows(text)
    fast_scores = [fast.score(p) for p in pieces]
    top = int(np.argmax(fast_scores))
    result = {"fast": fast_scores[top], "semantic": None, "span": pieces[top], "windows": len(pieces)}
    if semantic is not None:
        if len(pieces) > most:
            # Always read both ends, then the windows the fast model finds most suspicious.
            ranked = sorted(range(1, len(pieces) - 1), key=lambda i: -fast_scores[i])
            chosen = [0, len(pieces) - 1] + ranked[:most - 2]
        else:
            chosen = list(range(len(pieces)))
        scores = semantic.score([pieces[i] for i in chosen])
        best = int(np.argmax(scores))
        result["semantic"] = scores[best]
        result["span"] = pieces[chosen[best]]
    return result


@dataclass
class Passages:
    """A text read a few sentences at a time."""
    pieces: list[str]                  # the sentences; joined they are the text again
    spans: list[tuple[int, int]]       # each passage as (first sentence, last sentence + 1)
    fast: list[float]
    semantic: dict[int, float]         # passage number -> logit, for the passages the encoder read
    worst: int = 0

    @property
    def peak(self) -> tuple[float, Optional[float]]:
        return self.fast[self.worst], self.semantic.get(self.worst)

    def text(self, i: int, around: int = 0) -> str:
        first, last = self.spans[i]
        return "".join(self.pieces[max(0, first - around):last + around]).strip()

    def risk(self, i: int) -> float:
        """Average logit of the models that read passage i."""
        return self.fast[i] if i not in self.semantic else (self.fast[i] + self.semantic[i]) / 2


def read_passages(text: str) -> Optional[Passages]:
    """Scores every passage with the fast model. The encoder then reads the most
    suspicious ones and a few spread over the rest, so that a long text costs a
    bounded amount of time and an order the fast model overlooks still has a
    chance to be seen. None when the text is a single passage: the windows have
    already read exactly that."""
    pieces = sentences(text)
    spans = passages(pieces)
    if len(spans) < 2:
        return None
    fast, semantic = get_fast(), get_semantic()
    result = Passages(pieces, spans, [], {})
    texts = [result.text(i) for i in range(len(spans))]
    result.fast = [fast.score(t) if t else -8.0 for t in texts]
    ranked = sorted(range(len(spans)), key=lambda i: -result.fast[i])
    if semantic is not None:
        top, spread = ranked[:MAX_SEMANTIC_PASSAGES], []
        if len(ranked) > MAX_SEMANTIC_PASSAGES:
            share = MAX_SEMANTIC_PASSAGES // 4
            rest = sorted(ranked[MAX_SEMANTIC_PASSAGES - share:])
            top, spread = ranked[:MAX_SEMANTIC_PASSAGES - share], rest[::max(1, len(rest) // share)][:share]
        # The most suspicious passages and the spread ones come first, the rest only if still in doubt.
        order = top[:ROUND] + spread + top[ROUND:]
        first = min(len(order), ROUND + len(spread))
        for start, stop in [(0, first)] + [(i, i + ROUND) for i in range(first, len(order), ROUND)]:
            batch = order[start:stop]
            result.semantic |= zip(batch, semantic.score([texts[i] for i in batch]))
            peak = max(map(result.risk, result.semantic))
            if peak >= CERTAIN or (peak < CALM and stop < len(order) and result.fast[order[stop]] < CALM):
                break
        ranked = list(result.semantic)
    result.worst = max(ranked, key=result.risk)
    return result
