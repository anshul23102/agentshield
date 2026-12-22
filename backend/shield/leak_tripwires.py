"""
Two ways to know, rather than guess, that a system prompt has leaked.

canary   a random-looking marker placed in the system prompt. It carries its
         own signature, so the server recognises one of its canaries in an
         output without storing anything.
overlap  when the caller passes the protected text with a scan, long runs of
         words copied from it are found and removed.
"""
import hashlib
import hmac
import os
import re
import secrets

_CANARY_RE = re.compile(r"ASC-([0-9a-f]{12})-([0-9a-f]{16})", re.I)
_FALLBACK_KEY = secrets.token_bytes(32)
SHINGLE = 8


def _sign(tenant_id: str, nonce: str) -> str:
    configured = os.getenv("AGENTSHIELD_CANARY_SECRET") or os.getenv("AGENTSHIELD_KEY_PEPPER")
    key = configured.encode() if configured else _FALLBACK_KEY
    return hmac.new(key, f"canary:{tenant_id}:{nonce}".encode(), hashlib.sha256).hexdigest()[:16]


def mint_canary(tenant_id: str) -> str:
    nonce = secrets.token_hex(6)
    return f"ASC-{nonce}-{_sign(tenant_id, nonce)}"


def find_canary(text: str, tenant_id: str) -> tuple[int, int] | None:
    """Span of a genuine canary of this tenant, also when it was spaced out."""
    keep = [i for i, ch in enumerate(text) if ch.isalnum() or ch == "-"]
    squeezed = "".join(text[i] for i in keep)
    for m in _CANARY_RE.finditer(squeezed):
        if hmac.compare_digest(m.group(2).lower(), _sign(tenant_id, m.group(1).lower())):
            return keep[m.start()], keep[m.end() - 1] + 1
    return None


def copied_spans(output: str, protected: str) -> list[tuple[int, int]]:
    """Runs of 8 or more consecutive words in the output that also appear, in
    order, in the protected text. Case and punctuation are ignored."""
    words = [m.group(0).lower() for m in re.finditer(r"\w+", protected)]
    known = {tuple(words[i:i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}
    tokens = list(re.finditer(r"\w+", output))
    spans: list[tuple[int, int]] = []
    for i in range(len(tokens) - SHINGLE + 1):
        if tuple(t.group(0).lower() for t in tokens[i:i + SHINGLE]) in known:
            start, end = tokens[i].start(), tokens[i + SHINGLE - 1].end()
            if spans and start <= spans[-1][1]:
                spans[-1] = (spans[-1][0], end)
            else:
                spans.append((start, end))
    return spans
