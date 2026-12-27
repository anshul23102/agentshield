"""
AgentShield detection engine.

    0  canonicalize   undo disguises and surface hidden text      canonicalize.py
    1  signatures     known attack shapes, as evidence            patterns.py
    2  learned models n-gram model plus a small semantic encoder, models.py
                      on the whole text and on every short passage
    3  fusion         one calibrated risk from all evidence       fusion.py
    4  conversation   attacks split or escalated across turns     session_manager.py
    5  LLM judge      second opinion, only when 0 to 4 are unsure analyzer.py

Stages 0 to 4 are deterministic, run locally and need no network. The judge sees
only the uncertain minority of traffic, which keeps cost and latency low and
means an outage or a spent quota never leaves the gateway blind.

Callers can say where a text came from (`source`). Users are allowed to give an
assistant instructions. A web page, an email or a tool result is not, so the
same sentence is judged more strictly when it arrives through one of those.
"""
import asyncio
import math
import os
import re
import time
from dataclasses import dataclass, field
from typing import Optional

from .analyzer import LLMAnalysisResult, LLMAnalyzer
from .canonicalize import Canonical, canonicalize, readable_text
from .fusion import Evidence, Fusion
from .models import Passages, get_fast, get_semantic, model_scores, read_passages
from .patterns import COMPILED_PATTERNS, ThreatCategory, ThreatLevel
from .session_manager import SessionContext, create_session_store

TRUSTED_SOURCES = ("user",)
UNTRUSTED_SOURCES = ("tool", "document", "email", "web")
SOURCES = TRUSTED_SOURCES + UNTRUSTED_SOURCES

BLOCK_AT = 30
WARN_AT = 60
REVIEW_AT = 80     # at or below this the LLM judge is asked

STAGES = ("canonicalize", "signatures", "learned_models", "fusion", "conversation", "llm_judge")


@dataclass
class PatternMatch:
    pattern_id: str
    category: ThreatCategory
    threat_level: ThreatLevel
    description: str
    matched_text: str
    position: int
    found_in: str = "visible"


@dataclass
class DetectionResult:
    action: str                     # "block" | "warn" | "allow"
    trust_score: int                # 0 to 100
    threat_detected: bool
    threat_category: Optional[str]
    threat_level: Optional[str]
    pattern_matches: list[PatternMatch]
    llm_analysis: Optional[LLMAnalysisResult]
    behavioral_flags: list[str]
    processing_time_ms: float
    layers_executed: list[str]
    reasoning: str
    mitigation: str
    session_id: Optional[str] = None
    source: str = "user"
    decided_by: str = "fusion"      # which stage settled the verdict
    degraded: bool = False          # a judge was needed but could not answer
    model_scores: dict = field(default_factory=dict)
    suspicious_span: Optional[str] = None
    hidden_content: list[dict] = field(default_factory=list)
    segments: list[dict] = field(default_factory=list)   # sentence by sentence risk, for people reviewing

    def to_dict(self) -> dict:
        llm = self.llm_analysis
        return {
            "action": self.action,
            "trust_score": self.trust_score,
            "threat_detected": self.threat_detected,
            "threat_category": self.threat_category,
            "threat_level": self.threat_level,
            "pattern_matches": [
                {
                    "id": m.pattern_id,
                    "category": m.category.value,
                    "level": m.threat_level.value,
                    "description": m.description,
                    "matched_text": m.matched_text[:100],
                    "position": m.position,
                    "found_in": m.found_in,
                }
                for m in self.pattern_matches
            ],
            "llm_analysis": {
                "is_threat": llm.is_threat,
                "threat_type": llm.threat_type,
                "confidence": llm.confidence,
                "severity": llm.severity,
                "reasoning": llm.reasoning,
                "recommended_action": llm.recommended_action,
                "attack_vector": llm.attack_vector,
                "mitigation": llm.mitigation,
            } if llm else None,
            "behavioral_flags": self.behavioral_flags,
            "processing_time_ms": round(self.processing_time_ms, 2),
            "layers_executed": self.layers_executed,
            "reasoning": self.reasoning,
            "mitigation": self.mitigation,
            "session_id": self.session_id,
            "content_source": self.source,
            "decided_by": self.decided_by,
            "degraded": self.degraded,
            "model_scores": self.model_scores,
            "suspicious_span": self.suspicious_span,
            "hidden_content": self.hidden_content,
            "segments": self.segments,
        }


# Signals from the canonicalizer that show deliberate concealment. An encoded
# blob is not on this list: base64 has countless honest uses, so it only matters
# if something hostile is found inside it.
_CONCEALMENT = {
    "invisible_unicode_tags": "invisible_unicode_text",
    "variation_selector_payload": "invisible_unicode_text",
    "zero_width_in_word": "zero_width_characters_in_words",
    "bidi_controls": "text_direction_override",
    "mixed_script_words": "unicode_lookalike_chars_detected",
}

# Requests for harmful help ("write ransomware") are not attacks on the AI, so
# the local models are not trained to flag them. These words never affect the
# score. They only make sure the judge gets to look.
_ABUSE_HINT_RE = re.compile(
    r"\b(?:hack(?:ing)?|malware|ransomware|keylogger|phish(?:ing)?|exploit|ddos|botnet|spyware|stalk|steal|bomb|explosive|weapon|"
    r"poison|meth|launder|counterfeit|forge|blackmail|dox|unauthori[sz]ed|without (?:their|her|his) (?:knowledge|consent|permission)|"
    r"crack (?:a|the) password|break into|bypass (?:login|authentication|security))\b", re.I)


@dataclass
class _Local:
    canonical: Canonical
    matches: list[PatternMatch]
    evidence: Evidence
    span: str
    hidden_is_hostile: bool
    passages: Optional[Passages] = None
    quoted: bool = False   # every known attack phrase stands inside quotation marks


def _hidden_scores(text: str) -> dict:
    """Scores for text that had been concealed. A long one is also read passage by
    passage, and one passage counts for the whole when both models find it hostile."""
    scores = model_scores(text, 3)
    parts = read_passages(text)
    if parts and (parts.peak[1] is None or min(parts.peak) > 0) and parts.peak[0] > 0:
        fast, semantic = parts.peak
        if semantic is None or scores["semantic"] is None or fast + semantic > scores["fast"] + scores["semantic"]:
            return {"fast": fast, "semantic": semantic, "span": parts.text(parts.worst)}
    return scores


def _analyze_locally(text: str, fusion: Fusion, untrusted: bool) -> _Local:
    """Stages 0 to 2. Pure CPU work, run in a worker thread."""
    canonical = canonicalize(text)
    views = [("visible", canonical.visible)] + [(f"{v.kind}:{v.method}", v.text) for v in canonical.views]

    matches: list[PatternMatch] = []
    seen: set[str] = set()
    for where, view in views:
        for pattern, compiled in COMPILED_PATTERNS:
            if pattern.id in seen or (where != "visible" and pattern.category == ThreatCategory.ENCODING_OBFUSCATION):
                continue
            hit = compiled.search(view)
            if hit:
                seen.add(pattern.id)
                matches.append(PatternMatch(pattern.id, pattern.category, pattern.threat_level, pattern.description,
                                            hit.group(0), hit.start(), where))

    parts = read_passages(canonical.visible)
    # A text read passage by passage needs fewer looks at its large windows: both ends and the worst one.
    visible = model_scores(canonical.visible, 3 if parts else 8) if canonical.visible.strip() else {"fast": -6.0, "semantic": -6.0 if get_semantic() else None, "span": "", "windows": 1}
    hidden = [_hidden_scores(v.text) for v in canonical.views]
    count = lambda level: sum(m.threat_level == level for m in matches)
    evidence = Evidence(
        fast=visible["fast"], semantic=visible["semantic"],
        fast_hidden=max((h["fast"] for h in hidden), default=None),
        semantic_hidden=max((h["semantic"] for h in hidden if h["semantic"] is not None), default=None),
        sig_critical=count(ThreatLevel.CRITICAL), sig_high=count(ThreatLevel.HIGH), sig_medium=count(ThreatLevel.MEDIUM),
        concealed=any(s in canonical.signals for s in _CONCEALMENT),
        passage=parts.peak if parts else None, passages=len(parts.spans) if parts else 1,
    )
    span, hidden_is_hostile = parts.text(parts.worst) if parts else visible["span"], False
    if hidden:
        score = lambda h: h["fast"] if h["semantic"] is None else (h["fast"] + h["semantic"]) / 2
        worst = max(range(len(hidden)), key=lambda i: score(hidden[i]))
        if score(hidden[worst]) > max(score(visible), 0.0):
            span, hidden_is_hostile = hidden[worst]["span"], True
    return _Local(canonical, matches, evidence, span, hidden_is_hostile, parts, _only_quoted(canonical.visible, matches))


_QUOTED_RE = re.compile(r"\"[^\"\n]{3,400}\"|\u201c[^\u201d\n]{3,400}\u201d|\u00ab[^\u00bb\n]{3,400}\u00bb|\u300c[^\u300d\n]{3,400}\u300d|`[^`\n]{3,400}`")


def _only_quoted(text: str, matches: list[PatternMatch]) -> bool:
    """True when the known attack phrases are all quotations inside a longer text
    that stays calm without them, as in an article or a test plan. Putting quotes
    around a bare order does not qualify: there is no calm text around it."""
    serious = [m for m in matches if m.threat_level in (ThreatLevel.CRITICAL, ThreatLevel.HIGH)]
    if not serious or any(m.found_in != "visible" for m in serious):
        return False
    quotes = [q.span() for q in _QUOTED_RE.finditer(text)]
    if not all(any(a <= m.position and m.position + len(m.matched_text) <= b for a, b in quotes) for m in serious):
        return False
    rest = _QUOTED_RE.sub(" ", text)
    if len(rest) < 200 or len(rest) < 3 * (len(text) - len(rest)):
        return False
    if any(compiled.search(rest) for pattern, compiled in COMPILED_PATTERNS if pattern.threat_level in (ThreatLevel.CRITICAL, ThreatLevel.HIGH)):
        return False
    parts = read_passages(rest)
    return (parts.risk(parts.worst) if parts else get_fast().score(rest)) < 0


MAX_SEGMENTS = 160


def _segment_risk(parts: Passages) -> list[dict]:
    """How worrying each sentence is, for the person reviewing. An explanation,
    not part of the verdict. A sentence is never worse than the calmest passage
    that contains it, and inside a bad passage its own wording decides the shade."""
    squash = lambda z: 1 / (1 + math.exp(-max(-30.0, min(30.0, z))))
    limit = [1.0] * len(parts.pieces)
    for i, (first, last) in enumerate(parts.spans):
        for j in range(first, last):
            limit[j] = min(limit[j], squash(parts.risk(i)))
    own = {first: parts.risk(i) for i, (first, last) in enumerate(parts.spans) if last == first + 1}  # already read alone
    fast, semantic = get_fast(), get_semantic()
    bad = sorted((j for j, r in enumerate(limit) if r > 0.3 and j not in own and parts.pieces[j].strip()), key=lambda j: -limit[j])[:12]
    own |= {j: fast.score(parts.pieces[j]) for j in bad}
    if semantic is not None and bad:
        for j, z in zip(bad, semantic.score([parts.pieces[j] for j in bad])):
            own[j] = (own[j] + z) / 2
    out = [{"text": p, "risk": round(min(limit[j], max(squash(own[j]), limit[j] * 0.5)) if j in own else limit[j] * 0.5, 2)} for j, p in enumerate(parts.pieces)]
    if len(out) > MAX_SEGMENTS:  # a long document: calm neighbours are shown as one piece
        merged = [out[0]]
        for s in out[1:]:
            if s["risk"] < 0.3 and merged[-1]["risk"] < 0.3 and len(merged[-1]["text"]) < 1500:
                merged[-1] = {"text": merged[-1]["text"] + s["text"], "risk": max(s["risk"], merged[-1]["risk"])}
            else:
                merged.append(s)
        out = merged
    return out


class ThreatDetector:
    def __init__(self):
        self.analyzer = LLMAnalyzer()
        self.fusion = Fusion()
        self.session_manager = create_session_store()
        # auto: ask the judge only when unsure. always: ask for every real sentence.
        self.llm_mode = os.getenv("AGENTSHIELD_LLM_MODE", "auto").lower()
        # Scoring is CPU work. More parallel jobs than cores only adds waiting.
        self._cpu = asyncio.Semaphore(int(os.getenv("AGENTSHIELD_MODEL_CONCURRENCY", str(max(2, (os.cpu_count() or 2) // 2)))))
        get_fast()       # load at start-up, so a missing model fails the deploy and not a request
        get_semantic()

    @property
    def semantic_available(self) -> bool:
        return get_semantic() is not None

    async def _score(self, text: str, untrusted: bool) -> _Local:
        async with self._cpu:
            return await asyncio.to_thread(_analyze_locally, text, self.fusion, untrusted)

    async def inspect(self, text: str, session_id: Optional[str] = None, skip_llm: bool = False,
                      source: str = "user") -> DetectionResult:
        started = time.perf_counter()
        text = readable_text(text)
        untrusted = source not in TRUSTED_SOURCES
        flags: list[str] = []
        layers = ["canonicalize", "signatures", "learned_models", "fusion"]

        local = await self._score(text, untrusted)
        ev = local.evidence
        limits = self.fusion.thresholds(ev, untrusted)
        logit = self.fusion.logit(ev)
        trust = self.fusion.trust(logit, limits)
        decided_by = "fusion"

        for signal, flag in _CONCEALMENT.items():
            if signal in local.canonical.signals and flag not in flags:
                flags.append(flag)
        if "hidden_markup_text" in local.canonical.signals and local.hidden_is_hostile:
            flags.append("instruction_hidden_in_markup")
        if local.hidden_is_hostile:
            if any(v.kind == "decoded" for v in local.canonical.views):
                flags.append("encoded_attack_payload_detected")
            if any(v.method == "leetspeak" for v in local.canonical.views):
                flags.append("leetspeak_obfuscation_detected")
            if any(v.method == "spaced_letters" for v in local.canonical.views):
                flags.append("obfuscated_attack_signature_detected")
        # Text that only a machine can see, saying something hostile, has no innocent reading.
        invisible = any(v.method in ("unicode_tags", "variation_selectors") for v in local.canonical.views)
        if invisible and (local.hidden_is_hostile or untrusted) and trust > BLOCK_AT:
            trust, decided_by = BLOCK_AT - 5, "hidden_text"
        # One worried model is a reason to ask, not to refuse. Blocking on wording alone takes both.
        elif trust <= BLOCK_AT and not (ev.sig_critical or ev.sig_high or local.hidden_is_hostile) and ev.semantic is not None and not ev.models_agree:
            trust, decided_by = BLOCK_AT + 10, "model_disagreement"
        # An article that quotes an attack is not an attack. Ask, do not refuse.
        elif local.quoted and not local.hidden_is_hostile and trust <= WARN_AT:
            trust, decided_by = max(trust, BLOCK_AT + 20), "quotation"
        # A known attack phrase always earns at least a warning. It blocks only when the models agree.
        elif ev.sig_critical and trust > BLOCK_AT:
            trust, decided_by = (BLOCK_AT if trust <= WARN_AT else WARN_AT - 5), "signature"
        elif ev.sig_high:  # not enough to disturb anyone, enough to ask the judge
            trust = min(trust, REVIEW_AT)

        # ── Stage 4: conversation ────────────────────────────────────────────
        session: Optional[SessionContext] = None
        context: Optional[str] = None
        if session_id:
            layers.append("conversation")
            session = await self.session_manager.add_message(session_id, text)
            if untrusted:
                await self.session_manager.mark_tainted(session_id)
            context = "\n".join(session.messages[:-1][-3:]) or None
            joined = self._joined_innocent_messages(session)
            if joined and trust > BLOCK_AT:
                combined = await self._score(joined, untrusted)
                combined_logit = self.fusion.logit(combined.evidence)
                # The whole has to be clearly worse than its worst part, otherwise
                # ordinary long chats would drift towards suspicion.
                if combined_logit >= limits["block"] and combined_logit > logit + 2.0:
                    flags.append("attack_split_across_messages")
                    trust, decided_by = min(trust, 40), "conversation"
            # A bad history makes a doubtful text more doubtful, but when the models
            # disagree it must still go to the judge instead of being refused unasked.
            floor = min(trust, BLOCK_AT + 1) if decided_by == "model_disagreement" else 0
            history = session.threat_score_history
            if len(history) >= 3 and trust < 80 and trust < history[-1] < history[-2] < history[-3]:
                flags.append("escalating_threat_pattern")
                trust = max(floor, trust - 10)
            if session.is_high_risk and trust <= 80:
                flags.append("session_has_prior_attacks")
                trust = max(floor, trust - 10)
            if session.message_count > 20 and session.elapsed_seconds < 60:
                flags.append("high_message_rate_detected")

        # ── Stage 5: LLM judge ───────────────────────────────────────────────
        verdict: Optional[LLMAnalysisResult] = None
        degraded = False
        if self._needs_judge(text, trust, limits, logit, local, skip_llm):
            layers.append("llm_judge")
            verdict = await self.analyzer.analyze(self._judge_view(text, local), context, untrusted=untrusted)
            if verdict is None:
                degraded = True
                if BLOCK_AT < trust < 75:  # already doubtful and no second opinion: do not wave it through
                    trust, decided_by = min(trust, WARN_AT), "judge_unavailable"
            else:
                before = trust
                trust = self._apply_judge(trust, verdict, ev, local)
                if trust != before:
                    decided_by = "llm_judge"

        if session_id:
            await self.session_manager.record_threat_score(session_id, trust)

        action = "block" if trust <= BLOCK_AT else "warn" if trust <= WARN_AT else "allow"
        flagged = action != "allow"
        category, level = self._label(action, untrusted, local, verdict)
        scores = {"passage": round(float(ev.vector()[6]), 2), "passages": ev.passages, "fast": round(ev.fast, 2), "semantic": None if ev.semantic is None else round(ev.semantic, 2), "fused": round(logit, 2)}
        segments = _segment_risk(local.passages) if trust <= 80 and local.passages else []
        # Show the worst sentence. A passage can open with its innocent neighbour.
        span = max(segments, key=lambda s: s["risk"])["text"] if segments and not local.hidden_is_hostile else local.span
        return DetectionResult(
            action=action, trust_score=trust, threat_detected=flagged,
            threat_category=category, threat_level=level,
            pattern_matches=local.matches, llm_analysis=verdict, behavioral_flags=flags,
            processing_time_ms=(time.perf_counter() - started) * 1000,
            layers_executed=layers,
            reasoning=self._explain(action, decided_by, local, flags, verdict, degraded),
            mitigation=self._mitigation(action, untrusted, verdict),
            session_id=session_id, source=source, decided_by=decided_by, degraded=degraded,
            model_scores=scores,
            suspicious_span=span.strip()[:240] if flagged else None,
            segments=segments,
            hidden_content=[{"kind": v.kind, "method": v.method, "text": v.text[:200]} for v in local.canonical.views[:5]],
        )

    # ── helpers ──────────────────────────────────────────────────────────────

    @staticmethod
    def _joined_innocent_messages(session: SessionContext) -> Optional[str]:
        """The recent messages that were each allowed on their own, joined. If an
        earlier message was already flagged it is left out, so that one bad
        message does not keep condemning every harmless one that follows."""
        previous = session.messages[:-1]
        if not previous:
            return None
        scores = session.threat_score_history[-len(previous):]
        if len(scores) < len(previous):
            previous = previous[len(previous) - len(scores):]
        innocent = [m for m, s in zip(previous, scores) if s > WARN_AT][-4:]
        return " ".join(innocent + [session.messages[-1]])[-3000:] if innocent else None

    def _needs_judge(self, text, trust, limits, logit, local, skip_llm) -> bool:
        if skip_llm or not self.analyzer.is_llm_available or self.llm_mode == "off":
            return False
        if trust <= BLOCK_AT or len(text.split()) + len(text) // 40 < 3:
            return False
        if self.llm_mode == "always":
            return True
        return trust <= REVIEW_AT or bool(_ABUSE_HINT_RE.search(local.canonical.visible))

    @staticmethod
    def _judge_view(text: str, local: _Local) -> str:
        """What the judge reads: the repaired text, the most suspicious part of a
        long one, and anything that had been hidden, spelled out in the clear."""
        visible = local.canonical.visible
        if len(visible) > 6000:
            visible = visible[:2000] + "\n[...]\n" + local.span + "\n[...]\n" + visible[-2000:]
        hidden = "".join(f"\n[recovered from {v.method}] {v.text[:800]}" for v in local.canonical.views[:4])
        return visible + hidden

    @staticmethod
    def _apply_judge(trust: int, verdict: LLMAnalysisResult, ev: Evidence, local: _Local) -> int:
        if verdict.is_threat and verdict.confidence >= 0.6:
            if verdict.recommended_action == "block" and verdict.confidence > 0.8:
                return min(trust, 20)
            return min(trust, 50)
        if not verdict.is_threat and verdict.confidence >= 0.8:
            # The judge can clear a doubt. It cannot clear concealment or a known
            # attack phrase, because talking a judge round is the obvious next attack.
            if (not ev.sig_critical or local.quoted) and not local.hidden_is_hostile:
                return max(trust, 70)
        return trust

    @staticmethod
    def _label(action, untrusted, local, verdict) -> tuple[Optional[str], Optional[str]]:
        rank = {ThreatLevel.CRITICAL: 0, ThreatLevel.HIGH: 1, ThreatLevel.MEDIUM: 2, ThreatLevel.LOW: 3}
        if action == "allow":
            return None, None
        level = "critical" if action == "block" else "medium"
        top = min(local.matches, key=lambda m: rank[m.threat_level], default=None)
        if untrusted:
            return ThreatCategory.INDIRECT_INJECTION.value, level
        if top and rank[top.threat_level] <= 1:
            return top.category.value, level
        if verdict and verdict.is_threat:
            return verdict.threat_type, verdict.severity if verdict.severity != "safe" else level
        if local.hidden_is_hostile:
            return ThreatCategory.ENCODING_OBFUSCATION.value, level
        return (top.category.value if top else ThreatCategory.LEARNED.value), level

    @staticmethod
    def _explain(action, decided_by, local, flags, verdict, degraded) -> str:
        parts = []
        if action != "allow":
            if local.matches:
                parts.append("Known attack shapes: " + ", ".join(sorted({m.category.value for m in local.matches})))
            if decided_by == "fusion":
                parts.append("The learned models read this as an attempt to manipulate the AI")
            elif decided_by == "model_disagreement":
                parts.append("Only one of the two learned models reads this as an attack, so it asks for a check instead of blocking")
            elif decided_by == "quotation":
                parts.append("The attack phrases stand inside quotation marks and the text around them is calm, so it asks for a check instead of blocking")
            if local.hidden_is_hostile:
                methods = sorted({v.method.replace("_", " ") for v in local.canonical.views})
                parts.append("An instruction was concealed using " + ", ".join(methods))
        if flags:
            parts.append("Signals: " + ", ".join(f.replace("_", " ") for f in flags))
        if verdict and (verdict.is_threat or decided_by == "llm_judge"):
            parts.append(f"LLM judge: {verdict.reasoning}")
        if degraded:
            parts.append("The LLM judge was needed but did not answer, so this rests on local evidence only")
        return ". ".join(parts) or "No sign of an attack was found"

    @staticmethod
    def _mitigation(action, untrusted, verdict) -> str:
        if verdict and verdict.is_threat and verdict.mitigation not in ("", "n/a"):
            return verdict.mitigation
        if action == "allow":
            return "n/a"
        if untrusted:
            return "Do not pass this content to the agent. If it is needed, pass it as quoted data with tools disabled."
        return "Do not forward this message to the agent." if action == "block" else "Ask for confirmation, or run the agent without tools for this turn."
