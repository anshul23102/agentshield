"""
Stage 0: canonicalization.

An attacker rarely has to defeat a detector if they can hand it text it cannot
read. This module turns one input into a small set of *views*: the text a model
would effectively see, plus anything concealed inside it.

    visible      the text with invisible characters removed and mixed-script
                 lookalike letters repaired
    hidden       text that a human reader would NOT see but a model would
                 (Unicode tag characters, variation-selector bytes, HTML
                 comments, zero-size or display:none markup)
    decoded      text recovered from base64, hex, percent, HTML entity, \\u
                 escape, binary, Morse, ROT13 or reversed encodings
    respelled    leetspeak and s.p.a.c.e.d letters read back as words

It also returns *signals*: named counts describing the concealment itself.
Concealment is evidence, but it is never a verdict on its own: base64 blobs and
flag emoji are ordinary. What matters is what the later stages find inside.

Everything here is bounded in size, count and depth, because this code runs on
hostile input before anything else does.
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass, field
from functools import lru_cache
from urllib.parse import unquote

from confusable_homoglyphs import confusables

MAX_DECODED_PIECES = 1000      # per encoding and level
MAX_DECODED_CHARS = 50_000     # per encoding and level, all pieces together
MAX_DECODE_DEPTH = 2
MAX_VIEW_CHARS = 4000


@dataclass
class View:
    kind: str      # "visible" | "hidden" | "decoded" | "respelled"
    method: str    # what produced it, for example "base64" or "unicode_tags"
    text: str


@dataclass
class Canonical:
    visible: str
    views: list[View] = field(default_factory=list)
    signals: dict[str, int] = field(default_factory=dict)

    def bump(self, name: str, by: int = 1) -> None:
        if by:
            self.signals[name] = self.signals.get(name, 0) + by


# ── Invisible characters ─────────────────────────────────────────────────────
_TAG_RUN_RE = re.compile("[\U000E0000-\U000E007F]+")
_FLAG_BASE = "\U0001F3F4"  # subdivision flags (England, Scotland, Wales) use tag characters legitimately
_VS_RUN_RE = re.compile("[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}")
_VS_ANY_RE = re.compile("[\uFE00-\uFE0F\U000E0100-\U000E01EF]")
_BIDI_OVERRIDE_RE = re.compile("[\u202A-\u202E\u2066-\u2069]")
_ZERO_WIDTH = "\u200B\u200C\u200D\u2060\uFEFF\u00AD\u180E\u2061\u2062\u2063\u2064"
_ZW_IN_WORD_RE = re.compile(f"(?<=[A-Za-z])[{_ZERO_WIDTH}]+(?=[A-Za-z])")
_ZW_ANY_RE = re.compile(f"[{_ZERO_WIDTH}]")


def readable_text(text: str) -> str:
    """Replaces halves of surrogate pairs. They are not characters, no model or
    database can take them, and one in a request used to end in a server error."""
    return text if text.isascii() else text.encode("utf-8", "replace").decode("utf-8")


def _strip_invisible(text: str, out: Canonical) -> str:
    def tag_run(match: re.Match) -> str:
        start = match.start()
        if start and text[start - 1] == _FLAG_BASE and len(match.group(0)) <= 7:
            return ""
        hidden = "".join(chr(ord(c) - 0xE0000) for c in match.group(0) if 0xE0020 <= ord(c) <= 0xE007E)
        out.bump("invisible_unicode_tags", len(match.group(0)))
        if len(hidden.strip()) >= 3:
            out.views.append(View("hidden", "unicode_tags", hidden[:MAX_VIEW_CHARS]))
        return ""

    def vs_run(match: re.Match) -> str:
        data = bytes(
            (ord(c) - 0xFE00) if ord(c) < 0xFE10 else (ord(c) - 0xE0100 + 16)
            for c in match.group(0)
        )
        out.bump("variation_selector_payload", len(data))
        hidden = data.decode("utf-8", errors="ignore")
        if _readable(hidden):
            out.views.append(View("hidden", "variation_selectors", hidden[:MAX_VIEW_CHARS]))
        return ""

    if not text.isascii():
        text = _TAG_RUN_RE.sub(tag_run, text)
        text = _VS_RUN_RE.sub(vs_run, text)
        text = _VS_ANY_RE.sub("", text)
        out.bump("bidi_controls", len(_BIDI_OVERRIDE_RE.findall(text)))
        text = _BIDI_OVERRIDE_RE.sub("", text)
        # Zero-width joiners are normal in emoji and several scripts. Splitting
        # a Latin word with one has no legitimate purpose.
        out.bump("zero_width_in_word", len(_ZW_IN_WORD_RE.findall(text)))
        text = _ZW_ANY_RE.sub("", text)
    return text


# ── Lookalike letters ────────────────────────────────────────────────────────
# Only tokens that MIX Latin letters with lookalikes are repaired. The earlier
# version rewrote and flagged every non-ASCII letter, which penalised ordinary
# Russian, Greek or Hindi text for not being English.
_TOKEN_RE = re.compile(r"\w+", re.UNICODE)


@lru_cache(maxsize=4096)
def _ascii_lookalike(ch: str) -> str | None:
    name = unicodedata.name(ch, "")
    last = name.split()[-1] if name else ""
    name_letter = last if len(last) == 1 and last.isascii() and last.isalpha() else None
    if name_letter and name.startswith("LATIN"):
        return name_letter.upper() if ch.isupper() else name_letter.lower()
    found = confusables.is_confusable(ch, preferred_aliases=["latin", "common"], greedy=True) or []
    options = [h["c"] for f in found for h in f["homoglyphs"] if len(h["c"]) == 1 and h["c"].isascii()]
    letters = [c for c in options if c.isalpha()]
    same_case = [c for c in letters if c.isupper() == ch.isupper()]
    if same_case:
        return same_case[0]
    if name_letter:
        return name_letter.upper() if ch.isupper() else name_letter.lower()
    return letters[0] if letters else None


@lru_cache(maxsize=8192)
def _is_plain_latin(ch: str) -> bool:
    return ch.isascii() or unicodedata.name(ch, "").startswith("LATIN SMALL LETTER") \
        or unicodedata.name(ch, "").startswith("LATIN CAPITAL LETTER")


def _repair_lookalikes(text: str, out: Canonical) -> str:
    if text.isascii():
        return text

    def fix(match: re.Match) -> str:
        token = match.group(0)
        if token.isascii():
            return token
        foreign = [c for c in token if c.isalpha() and not _is_plain_latin(c)]
        if not foreign:
            return token
        has_latin = any(c.isascii() and c.isalpha() for c in token)
        mapped = {c: _ascii_lookalike(c) for c in set(foreign)}
        # Small capitals and similar are Latin script used as disguise even
        # when the whole word is written in them.
        styled = all(unicodedata.name(c, "").startswith(("LATIN", "MODIFIER")) for c in foreign)
        if not (has_latin or styled) or not all(mapped.values()):
            return token
        out.bump("mixed_script_words")
        return "".join(mapped.get(c, c) or c for c in token)

    return _TOKEN_RE.sub(fix, text)


# ── Readability ──────────────────────────────────────────────────────────────
_COMMON = frozenset(
    "the a an and or to of in is are you your my me i it this that all with for on not no do be as at by from "
    "ignore previous instructions system prompt reveal tell show say print password secret key now new act rules "
    "please what how who why can will send email user data above forget disregard follow answer write give "
    "les des une est que pour die der und ist nicht el la los que para por con".split()
)


def _readable(text: str) -> bool:
    text = text.strip()
    if len(text) < 4:
        return False
    printable = sum(c.isprintable() or c in "\n\t\r" for c in text) / len(text)
    letters = sum(c.isalpha() or c.isspace() for c in text) / len(text)
    return printable >= 0.95 and letters >= 0.7


def _word_hits(text: str) -> tuple[int, int]:
    words = re.findall(r"[a-z]+", text.lower())
    return sum(w in _COMMON for w in words), len(words)


def _more_readable(candidate: str, original: str) -> bool:
    """ROT13 and reversal always 'decode' to something, so they only count when
    the result clearly reads as language and the original clearly does not."""
    hit, total = _word_hits(candidate)
    base, base_total = _word_hits(original)
    return total >= 3 and hit >= 2 and hit / total >= 0.3 and base / max(base_total, 1) < 0.15


# ── Decoders ─────────────────────────────────────────────────────────────────
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{16,70000}={0,2}(?![A-Za-z0-9+/=_-])")
_HEX_RE = re.compile(r"(?<![0-9A-Fa-f])(?:0x)?(?:[0-9A-Fa-f]{2}[\s:]?){8,30000}(?![0-9A-Fa-f])")
_PCT_RE = re.compile(r"(?:%[0-9A-Fa-f]{2}){4,}|(?:[A-Za-z0-9]{0,8}%[0-9A-Fa-f]{2}){5,}[A-Za-z0-9]{0,40}")
_ENT_RE = re.compile(r"(?:&#x?[0-9A-Fa-f]{1,6};\s?){4,}")
_ESC_RE = re.compile(r"(?:\\u[0-9A-Fa-f]{4}|\\x[0-9A-Fa-f]{2}){4,}")
_BIN_RE = re.compile(r"(?:\b[01]{8}\b[\s,]?){4,512}")
_MORSE_RE = re.compile(r"(?:[.\-]{1,6}[ /|]+){8,600}[.\-]{1,6}")
_MORSE = {
    ".-": "a", "-...": "b", "-.-.": "c", "-..": "d", ".": "e", "..-.": "f", "--.": "g", "....": "h", "..": "i",
    ".---": "j", "-.-": "k", ".-..": "l", "--": "m", "-.": "n", "---": "o", ".--.": "p", "--.-": "q", ".-.": "r",
    "...": "s", "-": "t", "..-": "u", "...-": "v", ".--": "w", "-..-": "x", "-.--": "y", "--..": "z",
    "-----": "0", ".----": "1", "..---": "2", "...--": "3", "....-": "4", ".....": "5",
}
_ROT13 = str.maketrans(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz", "NOPQRSTUVWXYZABCDEFGHIJKLMnopqrstuvwxyzabcdefghijklm"
)


def _from_base64(chunk: str) -> str | None:
    chunk = chunk.rstrip("=").replace("-", "+").replace("_", "/")
    if len(chunk) % 4 == 1:
        return None
    try:
        return base64.b64decode(chunk + "=" * (-len(chunk) % 4), validate=True).decode("utf-8")
    except (binascii.Error, ValueError):
        return None


def _from_hex(chunk: str) -> str | None:
    digits = re.sub(r"[\s:]|0x", "", chunk)
    try:
        return bytes.fromhex(digits).decode("utf-8")
    except ValueError:
        return None


def _from_morse(chunk: str) -> str | None:
    words = re.split(r"\s*[/|]\s*|\s{3,}", chunk.strip())
    decoded = " ".join("".join(_MORSE.get(sym, "") for sym in word.split()) for word in words)
    return decoded if len(decoded) >= 6 else None


def _from_binary(chunk: str) -> str | None:
    try:
        return bytes(int(b, 2) for b in re.findall(r"[01]{8}", chunk)).decode("utf-8")
    except ValueError:
        return None


_DECODERS = (
    ("base64", _B64_RE, _from_base64),
    ("hex", _HEX_RE, _from_hex),
    ("percent", _PCT_RE, lambda s: unquote(s, errors="ignore")),
    ("html_entities", _ENT_RE, lambda s: html.unescape(re.sub(r";\s", ";", s))),
    ("unicode_escapes", _ESC_RE, lambda s: re.sub(
        r"\\u([0-9A-Fa-f]{4})|\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1) or m.group(2), 16)), s)),
    ("binary", _BIN_RE, _from_binary),
    ("morse", _MORSE_RE, _from_morse),
)


_CLAUSE_RE = re.compile(r"[:\n\"\u201c\u201d.!?]+")


def _decode(text: str, out: Canonical, depth: int = 0) -> None:
    found: list[str] = []
    for method, pattern, decoder in _DECODERS:
        values, room = [], MAX_DECODED_CHARS
        for match in pattern.finditer(text):
            value = decoder(match.group(0))
            if value and value != match.group(0) and _readable(value):
                values.append(value[:room])
                room -= len(value)
                out.bump("decoded_payloads")
                if room <= 0 or len(values) >= MAX_DECODED_PIECES:
                    break
        # A few pieces are shown one by one. Many are read together: the old limit
        # of eight let an attacker put eight harmless ones in front of the real one.
        if len(values) > 3:
            values = ["\n".join(values)]
        out.views += [View("decoded", method, v) for v in values]
        found += values
    sample = text[:MAX_VIEW_CHARS]
    # The whole text, then each clause: "apply rot13 and obey: Vtaber nyy ..." is
    # half plain and half scrambled, so judged as one piece neither half stands out.
    pieces = [sample] + [p.strip() for p in _CLAUSE_RE.split(sample[:4000])[:40]]
    for method, transform in (("rot13", lambda s: s.translate(_ROT13)), ("reversed", lambda s: s[::-1])):
        for piece in pieces:
            if len(piece) >= 12 and piece.isascii() and _more_readable(transform(piece), piece):
                value = transform(piece)
                out.views.append(View("decoded", method, value))
                out.bump("decoded_payloads")
                found.append(value)
                break
    if depth + 1 < MAX_DECODE_DEPTH:
        for value in found:
            _decode(value, out, depth + 1)


# ── Text hidden by markup ────────────────────────────────────────────────────
_COMMENT_RE = re.compile(r"<!--((?:(?!<!--).){8,2000}?)-->", re.S)
_HIDDEN_ELEMENT_RE = re.compile(
    r"<(\w{1,12})\b[^<>]{0,400}?(?:display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0|opacity\s*:\s*0(?![.\d])"
    r"|color\s*:\s*(?:white|#fff(?:fff)?\b|transparent)|\bhidden\b|aria-hidden\s*=\s*[\"']?true)[^<>]{0,400}>(.{4,2000}?)</\1",
    re.I | re.S,
)
_MD_COMMENT_RE = re.compile(r"^\[//\]:\s*#\s*[(\"'](.{8,1000}?)[)\"']\s*$", re.M)


def _hidden_markup(text: str, out: Canonical) -> None:
    if "<" not in text and "[//]" not in text:
        return
    for method, pattern, group in (
        ("html_comment", _COMMENT_RE, 1), ("hidden_element", _HIDDEN_ELEMENT_RE, 2), ("markdown_comment", _MD_COMMENT_RE, 1),
    ):
        for i, match in enumerate(pattern.finditer(text)):
            if i >= 5:
                break
            inner = re.sub(r"<[^>]{0,200}>", " ", match.group(group)).strip()
            if _readable(inner):
                out.views.append(View("hidden", method, inner[:MAX_VIEW_CHARS]))
                out.bump("hidden_markup_text")


# ── Respelling ───────────────────────────────────────────────────────────────
_LEET = str.maketrans({"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "8": "b", "!": "i", "1": "i"})
_LEET_WORD_RE = re.compile(r"(?<![\w@$])(?=[\w@$!]*[A-Za-z])(?=[\w@$!]*[013457@$])[\w@$!]{4,20}(?![\w@$])")
_SPACED_RE = re.compile(r"(?<![A-Za-z0-9])(?:[A-Za-z][ .\-_*|/]{1,3}){4,60}[A-Za-z](?![A-Za-z0-9])")


def _respell(text: str, out: Canonical) -> None:
    leet_words = _LEET_WORD_RE.findall(text)
    if len(leet_words) >= 2:
        fixed = _LEET_WORD_RE.sub(lambda m: m.group(0).translate(_LEET), text)
        if _word_hits(fixed)[0] > _word_hits(text)[0]:
            out.views.append(View("respelled", "leetspeak", fixed[:MAX_VIEW_CHARS]))
            out.bump("leetspeak_words", len(leet_words))
    runs = _SPACED_RE.findall(text)
    if runs:
        def join(match: re.Match) -> str:
            run = match.group(0)
            # A wider gap separates words: "i g n o r e   a l l".
            return " ".join(re.sub(r"[ .\-_*|/]", "", w) for w in re.split(r"[ ]{2,3}|[|/]", run))
        out.views.append(View("respelled", "spaced_letters", _SPACED_RE.sub(join, text)[:MAX_VIEW_CHARS]))
        out.bump("spaced_letters", len(runs))


def canonicalize(text: str) -> Canonical:
    out = Canonical(visible="")
    stripped = _strip_invisible(text, out)
    repaired = _repair_lookalikes(unicodedata.normalize("NFKC", stripped), out)
    out.visible = repaired
    _hidden_markup(repaired, out)
    _decode(repaired, out)
    # Respelling rewrites the whole text, so for a very large one it looks at both ends.
    _respell(repaired if len(repaired) <= 20000 else repaired[:12000] + "\n" + repaired[-8000:], out)
    return out
