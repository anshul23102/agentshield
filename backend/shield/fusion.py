"""
Stage 3: evidence fusion.

Every earlier stage produces evidence, not verdicts. This module combines that
evidence into one calibrated logit with weights LEARNED from held-out data
(training/calibrate.py), then maps the logit to the 0 to 100 trust score.

The previous scorer subtracted hand-picked points (75 for this, 30 for that).
Those numbers could not be justified, and a phrase match alone could block.
"""
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

import numpy as np

from .models import MODEL_DIR

FEATURES = ("fast", "semantic", "sig_critical", "sig_high", "sig_medium", "concealed", "passage", "length")
MAX_LENGTH = 6.0  # padding a text beyond 64 passages buys an attacker nothing more


@dataclass
class Evidence:
    fast: float
    semantic: Optional[float] = None
    fast_hidden: Optional[float] = None
    semantic_hidden: Optional[float] = None
    sig_critical: int = 0
    sig_high: int = 0
    sig_medium: int = 0
    concealed: bool = False
    passage: Optional[tuple[float, Optional[float]]] = None   # both models on the worst passage
    passages: int = 1

    @property
    def models_agree(self) -> bool:
        """Both learned models see an attack, in the whole text or in one passage of it."""
        whole = self.semantic is not None and min(self.vector()[:2]) > 0
        return whole or (self.passage is not None and self.passage[1] is not None and min(self.passage) > 0)

    def vector(self) -> np.ndarray:
        # Hidden or decoded text counts exactly as if it had been written in the
        # open. Whoever reads the message will read that part too.
        worst = lambda *v: float(np.clip(max(x for x in v if x is not None), -8.0, 8.0))
        fast = worst(self.fast, self.fast_hidden)
        semantic = 0.0 if self.semantic is None else worst(self.semantic, self.semantic_hidden)
        whole = fast if self.semantic is None else (fast + semantic) / 2
        known = [x for x in self.passage or () if x is not None]
        # The more passages there are, the higher the worst of them scores by chance alone.
        return np.array([
            fast, semantic,
            float(min(self.sig_critical, 1)), float(min(self.sig_high, 2)), float(min(self.sig_medium, 2)), float(self.concealed),
            worst(sum(known) / len(known)) if known else whole, -min(float(np.log2(max(1, self.passages))), MAX_LENGTH),
        ])


class Fusion:
    def __init__(self, path: Path = MODEL_DIR / "fusion.json"):
        self._config = json.loads(Path(path).read_text())

    def _mode(self, evidence: Evidence) -> dict:
        return self._config["full" if evidence.semantic is not None else "fast_only"]

    def logit(self, evidence: Evidence) -> float:
        mode = self._mode(evidence)
        return float(np.dot(mode["weights"], evidence.vector()) + mode["bias"])

    def thresholds(self, evidence: Evidence, untrusted: bool) -> dict:
        return self._mode(evidence)["thresholds"]["untrusted" if untrusted else "user"]

    @staticmethod
    def trust(logit: float, t: dict) -> int:
        """Piecewise mapping, so the public contract stays fixed (30 or below is
        block, 60 or below is warn) while the thresholds behind it are fitted."""
        xs = [t["review"] - 4.0, t["review"], t["warn"], t["block"], t["block"] + 5.0]
        return int(round(float(np.interp(logit, xs, [100, 80, 60, 30, 0]))))
