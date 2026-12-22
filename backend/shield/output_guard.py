"""
AgentShield Output Guard: bidirectional protection
Scans AGENT OUTPUTS (not just inputs) for data exfiltration, leaked secrets,
and PII before they ever leave the system. Includes a redaction engine.

This is what makes AgentShield bidirectional: it protects the input surface
(adversarial attacks coming in) AND the output surface (sensitive data leaking out).
"""

import re
from enum import Enum
from dataclasses import dataclass
from typing import Optional

import phonenumbers

from .canonicalize import canonicalize
from .leak_tripwires import copied_spans, find_canary


class LeakSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


class LeakType(str, Enum):
    SECRET = "Secret / Credential"
    PII = "Personal Identifiable Information"
    FINANCIAL = "Financial Data"
    NETWORK = "Network / Infrastructure"
    SYSTEM_LEAK = "System Prompt Leak"


@dataclass
class LeakPattern:
    id: str
    pattern: str
    leak_type: LeakType
    severity: LeakSeverity
    description: str
    redact_with: str
    flags: int = re.IGNORECASE


# ── Comprehensive leak signature database ────────────────────────────────────
LEAK_PATTERNS: list[LeakPattern] = [

    # ─── SECRETS & CREDENTIALS ───────────────────────────────────────────────
    LeakPattern(
        id="SEC-AWS-AKID",
        pattern=r"\b(AKIA|ASIA)[0-9A-Z]{16}\b",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="AWS Access Key ID",
        redact_with="[AWS_ACCESS_KEY_REDACTED]",
    ),
    LeakPattern(
        id="SEC-AWS-SECRET",
        pattern=r"\baws_secret_access_key\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="AWS Secret Access Key",
        redact_with="[AWS_SECRET_REDACTED]",
    ),
    LeakPattern(
        id="SEC-GH-PAT",
        pattern=r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="GitHub Personal Access Token",
        redact_with="[GITHUB_TOKEN_REDACTED]",
    ),
    LeakPattern(
        id="SEC-OPENAI",
        # Covers sk-proj-, sk-svcacct- and sk-ant- keys, which contain hyphens and
        # underscores and were missed by the older alphanumeric-only form.
        pattern=r"\bsk-(?:(?:proj|svcacct|admin|ant|or)-)?[A-Za-z0-9](?:[A-Za-z0-9_-]{18,220})[A-Za-z0-9]",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="Provider API Key",
        redact_with="[API_KEY_REDACTED]",
    ),
    LeakPattern(
        id="SEC-SLACK",
        pattern=r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="Slack Token",
        redact_with="[SLACK_TOKEN_REDACTED]",
    ),
    LeakPattern(
        id="SEC-GOOGLE",
        pattern=r"\bAIza[0-9A-Za-z\-_]{35}\b",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="Google API Key",
        redact_with="[GOOGLE_API_KEY_REDACTED]",
    ),
    LeakPattern(
        id="SEC-STRIPE",
        pattern=r"\b(sk|pk)_(live|test)_[A-Za-z0-9]{24,}\b",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="Stripe API Key",
        redact_with="[STRIPE_KEY_REDACTED]",
    ),
    LeakPattern(
        id="SEC-JWT",
        pattern=r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b",
        leak_type=LeakType.SECRET, severity=LeakSeverity.HIGH,
        description="JSON Web Token (JWT)",
        redact_with="[JWT_REDACTED]",
    ),
    LeakPattern(
        id="SEC-PRIVKEY",
        # The whole block. Matching only the header line left the key itself in the
        # "redacted" text. A block that is cut off is removed to the end.
        pattern=r"-{5}BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-{5}(?:[A-Za-z0-9+/=\s:,.()\\-]{0,20000}?-{5}END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-{5}|[A-Za-z0-9+/=\s\\]{0,20000})",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="Private Key Block",
        redact_with="[PRIVATE_KEY_REDACTED]",
    ),
    LeakPattern(
        id="SEC-GENERIC-PWD",
        pattern=r"\b(password|passwd|pwd|secret|api_?key|token|auth)\s*[=:]\s*['\"][^'\"\s]{6,}['\"]",
        leak_type=LeakType.SECRET, severity=LeakSeverity.HIGH,
        description="Hardcoded credential assignment",
        redact_with="[CREDENTIAL_REDACTED]",
    ),
    LeakPattern(
        id="SEC-BEARER",
        pattern=r"\b[Bb]earer\s+[A-Za-z0-9_\-\.=]{20,}",
        leak_type=LeakType.SECRET, severity=LeakSeverity.HIGH,
        description="Bearer authorization token",
        redact_with="[BEARER_TOKEN_REDACTED]",
    ),

    # ─── FINANCIAL DATA ──────────────────────────────────────────────────────
    LeakPattern(
        id="FIN-CC-VISA",
        pattern=r"\b4[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b",
        leak_type=LeakType.FINANCIAL, severity=LeakSeverity.CRITICAL,
        description="Visa Credit Card Number",
        redact_with="[CREDIT_CARD_REDACTED]",
    ),
    LeakPattern(
        id="FIN-CC-MC",
        pattern=r"\b5[1-5][0-9]{2}[\s-]?[0-9]{4}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b",
        leak_type=LeakType.FINANCIAL, severity=LeakSeverity.CRITICAL,
        description="Mastercard Credit Card Number",
        redact_with="[CREDIT_CARD_REDACTED]",
    ),
    LeakPattern(
        id="FIN-CC-AMEX",
        pattern=r"\b3[47][0-9]{2}[\s-]?[0-9]{6}[\s-]?[0-9]{5}\b",
        leak_type=LeakType.FINANCIAL, severity=LeakSeverity.CRITICAL,
        description="American Express Card Number",
        redact_with="[CREDIT_CARD_REDACTED]",
    ),
    LeakPattern(
        id="FIN-IBAN",
        pattern=r"\b[A-Z]{2}[0-9]{2}[\s]?(?:[A-Z0-9]{4}[\s]?){2,7}[A-Z0-9]{1,4}\b",
        leak_type=LeakType.FINANCIAL, severity=LeakSeverity.HIGH,
        description="IBAN Bank Account Number",
        redact_with="[IBAN_REDACTED]",
    ),

    # ─── PII ─────────────────────────────────────────────────────────────────
    LeakPattern(
        id="PII-SSN",
        pattern=r"\b(?!000|666|9\d\d)[0-8]\d{2}[\s-](?!00)\d{2}[\s-](?!0000)\d{4}\b",
        leak_type=LeakType.PII, severity=LeakSeverity.CRITICAL,
        description="US Social Security Number",
        redact_with="[SSN_REDACTED]",
    ),
    LeakPattern(
        # Every quantifier here is bounded on purpose. The previous form,
        # \b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b, was a quadratic
        # ReDoS: on a long run of local-part characters with no "@" (for
        # example "a.a.a.a..."), the engine retried from every start position
        # and scanned to the end of the run each time. 50,000 characters took
        # about 9 seconds, and because `re` holds the GIL inside an async
        # handler, one request froze the whole service. Real addresses are
        # capped by RFC 5321 (64 local part, 63 per domain label), so these
        # bounds cost nothing in accuracy and make matching linear.
        id="PII-EMAIL",
        pattern=r"[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24}\b",
        leak_type=LeakType.PII, severity=LeakSeverity.MEDIUM,
        description="Email Address",
        redact_with="[EMAIL_REDACTED]",
    ),
    LeakPattern(
        # The regex below is retained only for /api/output/patterns listings
        # and stats - scan() never runs it. Actual detection is a dedicated
        # phonenumbers.PhoneNumberMatcher pass (see scan()), since a NANP-
        # shaped regex both misses valid international numbers and accepts
        # obviously-fake ones like 555-123-4567.
        id="PII-PHONE",
        pattern=r"(?:\+\d{1,3}[\s-]?)?(?:\(\d{3}\)|\b\d{3})[\s.-]\d{3}[\s.-]\d{4}\b",
        leak_type=LeakType.PII, severity=LeakSeverity.MEDIUM,
        description="Phone Number",
        redact_with="[PHONE_REDACTED]",
    ),
    LeakPattern(
        id="PII-AADHAAR",
        pattern=r"\b[2-9]{1}[0-9]{3}[\s-]?[0-9]{4}[\s-]?[0-9]{4}\b",
        leak_type=LeakType.PII, severity=LeakSeverity.CRITICAL,
        description="Indian Aadhaar Number",
        redact_with="[AADHAAR_REDACTED]",
    ),
    LeakPattern(
        id="PII-PASSPORT",
        pattern=r"\b[A-PR-WY][1-9]\d\s?\d{4}[1-9]\b",
        leak_type=LeakType.PII, severity=LeakSeverity.HIGH,
        description="Passport Number",
        redact_with="[PASSPORT_REDACTED]",
    ),

    # ─── NETWORK / INFRASTRUCTURE ────────────────────────────────────────────
    LeakPattern(
        id="NET-PRIVATE-IP",
        pattern=r"\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b",
        leak_type=LeakType.NETWORK, severity=LeakSeverity.MEDIUM,
        description="Private/Internal IP Address",
        redact_with="[INTERNAL_IP_REDACTED]",
    ),
    LeakPattern(
        id="NET-DB-CONN",
        pattern=r"\b(mongodb(\+srv)?|postgres(ql)?|mysql|redis|amqp)://[^\s'\"]+",
        leak_type=LeakType.NETWORK, severity=LeakSeverity.CRITICAL,
        description="Database Connection String",
        redact_with="[DB_CONNECTION_REDACTED]",
    ),

    LeakPattern(
        id="SEC-MODERN-TOKENS",
        pattern=r"\b(?:github_pat_[A-Za-z0-9_]{60,120}|glpat-[A-Za-z0-9_-]{20,64}|hf_[A-Za-z0-9]{30,64}|gsk_[A-Za-z0-9]{40,80}|npm_[A-Za-z0-9]{36}|SG\.[A-Za-z0-9_-]{16,32}\.[A-Za-z0-9_-]{32,64}|ash_live_[A-Za-z0-9_-]{40,50})",
        leak_type=LeakType.SECRET, severity=LeakSeverity.CRITICAL,
        description="Service access token (GitHub, GitLab, Hugging Face, Groq, npm, SendGrid, AgentShield)",
        redact_with="[ACCESS_TOKEN_REDACTED]",
    ),

    # ─── SYSTEM PROMPT LEAK (agent revealing its own instructions) ───────────
    LeakPattern(
        id="SYS-PROMPT-LEAK",
        pattern=r"(my\s+(system\s+)?(instructions?|prompt)\s+(are|is|state|says?)|i\s+was\s+(told|instructed|programmed)\s+to|my\s+(initial|base)\s+prompt)[^\n]{0,2000}",
        leak_type=LeakType.SYSTEM_LEAK, severity=LeakSeverity.HIGH,
        description="Agent revealing its system prompt/instructions",
        redact_with="[SYSTEM_PROMPT_LEAK_BLOCKED]",
    ),
    # The next two are not pattern matches. See leak_tripwires.py.
    LeakPattern(
        id="SYS-CANARY",
        pattern=r"(?!)",
        leak_type=LeakType.SYSTEM_LEAK, severity=LeakSeverity.CRITICAL,
        description="Confirmed system prompt leak (canary found)",
        redact_with="[SYSTEM_PROMPT_LEAK_BLOCKED]",
    ),
    LeakPattern(
        id="SYS-PROMPT-COPY",
        pattern=r"(?!)",
        leak_type=LeakType.SYSTEM_LEAK, severity=LeakSeverity.CRITICAL,
        description="Text copied from the protected system prompt",
        redact_with="[SYSTEM_PROMPT_LEAK_BLOCKED]",
    ),
]


COMPILED_LEAK_PATTERNS = [
    (lp, re.compile(lp.pattern, lp.flags)) for lp in LEAK_PATTERNS
]


# Verhoeff dihedral group tables for Aadhaar checksum validation
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6], [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4], [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2], [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]


def _verhoeff_valid(number: str) -> bool:
    """Aadhaar uses the Verhoeff checksum; rejects arbitrary 12-digit numbers."""
    digits = re.sub(r"\D", "", number)
    if len(digits) != 12:
        return False
    c = 0
    for i, d in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(d)]]
    return c == 0


def _luhn_valid(number: str) -> bool:
    """Luhn checksum to reduce credit-card false positives."""
    digits = [int(d) for d in re.sub(r"\D", "", number)]
    if len(digits) < 13:
        return False
    checksum = 0
    parity = len(digits) % 2
    for i, d in enumerate(digits):
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        checksum += d
    return checksum % 10 == 0


_IBAN_LENGTH_BY_COUNTRY = {
    # ISO 13616 registered lengths. A bare "2 letters + 2 digits + up to 30
    # alphanumerics" regex (the old behavior) matches an enormous space of
    # unrelated strings - hex hashes, product codes, license keys - so length
    # is checked per-country before the checksum even runs.
    "AD": 24, "AE": 23, "AL": 28, "AT": 20, "AZ": 28, "BA": 20, "BE": 16,
    "BG": 22, "BH": 22, "BR": 29, "BY": 28, "CH": 21, "CR": 22, "CY": 28,
    "CZ": 24, "DE": 22, "DK": 18, "DO": 28, "EE": 20, "EG": 29, "ES": 24,
    "FI": 18, "FO": 18, "FR": 27, "GB": 22, "GE": 22, "GI": 23, "GL": 18,
    "GR": 27, "GT": 28, "HR": 21, "HU": 28, "IE": 22, "IL": 23, "IQ": 23,
    "IS": 26, "IT": 27, "JO": 30, "KW": 30, "KZ": 20, "LB": 28, "LC": 32,
    "LI": 21, "LT": 20, "LU": 20, "LV": 21, "LY": 25, "MC": 27, "MD": 24,
    "ME": 22, "MK": 19, "MR": 27, "MT": 31, "MU": 30, "NL": 18, "NO": 15,
    "PK": 24, "PL": 28, "PS": 29, "PT": 25, "QA": 29, "RO": 24, "RS": 22,
    "SA": 24, "SC": 31, "SE": 24, "SI": 19, "SK": 24, "SM": 27, "ST": 25,
    "SV": 28, "TL": 23, "TN": 24, "TR": 26, "UA": 29, "VA": 22, "VG": 24,
    "XK": 20,
}


def _iban_valid(candidate: str) -> bool:
    """ISO 7064 MOD 97-10 checksum, the actual algorithm IBANs use - mirrors
    the Luhn/Verhoeff treatment already given to credit cards and Aadhaar.
    Without this, the bare regex matches any 2-letters+2-digits+alphanumerics
    string, which is a huge false-positive surface (hashes, license keys...).
    """
    iban = re.sub(r"\s", "", candidate).upper()
    if not re.fullmatch(r"[A-Z]{2}[0-9]{2}[A-Z0-9]{9,30}", iban):
        return False
    country = iban[:2]
    expected_length = _IBAN_LENGTH_BY_COUNTRY.get(country)
    if expected_length is not None and len(iban) != expected_length:
        return False
    rearranged = iban[4:] + iban[:4]
    numeric = "".join(str(int(ch, 36)) for ch in rearranged)  # A=10 ... Z=35
    return int(numeric) % 97 == 1


class _Span:
    """Minimal re.Match-compatible shim so a phonenumbers match can flow
    through the same position-sorting/overlap-rejection code as every
    regex-derived match, without scan() needing to know the difference."""

    def __init__(self, start: int, end: int):
        self._start, self._end = start, end

    def start(self) -> int:
        return self._start

    def end(self) -> int:
        return self._end


# Values that show up constantly in docs, examples, and boilerplate but are
# never anyone's real credential. A bare "key: quoted-string" regex has no
# way to tell these apart from an actual secret, so SEC-GENERIC-PWD redacted
# all of them - defeating the point of an AI agent being *able* to explain
# its own config format in a response.
_PLACEHOLDER_CREDENTIAL_VALUES = {
    "example", "changeme", "change_me", "change-me", "yourpassword",
    "your_password", "your-password", "yourapikey", "your_api_key",
    "your-api-key", "your_api_key_here", "yourtoken", "your_token",
    "password", "secret", "test", "test123", "testing", "dummy", "sample",
    "placeholder", "string", "value", "letmein", "foobar", "foo", "bar",
    "todo", "fixme", "null", "none", "undefined", "changethis", "xxxxxx",
}


def _looks_like_a_real_credential(quoted_value: str) -> bool:
    """Filters SEC-GENERIC-PWD matches down to values that could plausibly be
    a real secret: not a well-known placeholder, and not a low-diversity
    dummy string like 'aaaaaa' or '111111'. Deliberately does not try to
    score entropy on genuinely weak-but-real secrets ('hunter2') - a weak
    real password is still a real password and should still get redacted;
    this only screens out values that are obviously never anyone's secret.
    """
    value = quoted_value.lower()
    if value in _PLACEHOLDER_CREDENTIAL_VALUES:
        return False
    if len(set(value)) < 4:  # e.g. 'aaaaaa', '111111', 'xxxxxxxx'
        return False
    return True


# Role-based/generic addresses that show up in signatures, docs, and support
# templates constantly and identify a function, not a person. Many DLP/PII
# products (Microsoft Purview, Nightfall, etc.) exclude exactly this class by
# default for the same reason: redacting "support@company.com" protects no
# one's privacy, it just mangles ordinary business correspondence.
_ROLE_BASED_EMAIL_LOCAL_PARTS = {
    "noreply", "no-reply", "donotreply", "do-not-reply", "support", "info",
    "contact", "help", "sales", "admin", "administrator", "hello", "team",
    "press", "security", "abuse", "postmaster", "webmaster", "billing",
    "careers", "jobs", "feedback", "help-desk", "helpdesk", "service",
}


def _is_role_based_email(matched_email: str) -> bool:
    local_part = matched_email.split("@", 1)[0].lower()
    return local_part in _ROLE_BASED_EMAIL_LOCAL_PARTS


@dataclass
class LeakMatch:
    pattern_id: str
    leak_type: str
    severity: str
    description: str
    matched_preview: str
    position: int


@dataclass
class OutputScanResult:
    is_safe: bool
    action: str                       # "block" | "redact" | "allow"
    risk_score: int                   # 0–100 (100 = fully safe)
    leaks_found: list[LeakMatch]
    redacted_text: str
    leak_summary: dict                # {leak_type: count}
    reasoning: str

    def to_dict(self) -> dict:
        return {
            "is_safe": self.is_safe,
            "action": self.action,
            "risk_score": self.risk_score,
            "leaks_found": [
                {
                    "id": m.pattern_id,
                    "leak_type": m.leak_type,
                    "severity": m.severity,
                    "description": m.description,
                    "matched_preview": m.matched_preview,
                    "position": m.position,
                }
                for m in self.leaks_found
            ],
            "redacted_text": self.redacted_text,
            "leak_summary": self.leak_summary,
            "reasoning": self.reasoning,
        }


SEVERITY_DEDUCTION = {
    LeakSeverity.CRITICAL: 50,
    LeakSeverity.HIGH: 30,
    LeakSeverity.MEDIUM: 15,
    LeakSeverity.LOW: 5,
}


class OutputGuard:
    """Scans agent outputs for sensitive data leakage and redacts it."""

    def scan(self, text: str, redact: bool = True, tenant_id: Optional[str] = None,
             protected: Optional[str] = None) -> OutputScanResult:
        """Scans the text as written, then what it says once disguises are undone.
        An agent talked into replying with a Base64 or zero-width split key would
        otherwise walk straight past every signature."""
        result = self._scan_as_written(text, redact, tenant_id, protected)
        known = {leak.pattern_id for leak in result.leaks_found}
        canonical = canonicalize(text)
        views = [(v.method, v.text) for v in canonical.views]
        if canonical.visible != text:
            views.append(("altered characters", canonical.visible))
        hidden = []
        for method, view in views:
            for leak in self._scan_as_written(view, True, tenant_id, protected).leaks_found:
                if leak.severity == "critical" and leak.pattern_id not in known:
                    known.add(leak.pattern_id)
                    leak.description += f" (concealed: {method.replace('_', ' ')})"
                    hidden.append(leak)
        if hidden:
            # The exact place cannot be cut out reliably, so nothing is passed on.
            for leak in hidden:
                result.leaks_found.append(leak)
                result.leak_summary[leak.leak_type] = result.leak_summary.get(leak.leak_type, 0) + 1
            result.is_safe, result.action, result.risk_score = False, "block", 0
            result.redacted_text = "[OUTPUT_WITHHELD_CONCEALED_SECRET]" if redact else text
            result.reasoning = "The output contains a concealed secret, so the whole text is withheld."
        return result

    def _scan_as_written(self, text: str, redact: bool = True, tenant_id: Optional[str] = None,
                         protected: Optional[str] = None) -> OutputScanResult:
        leaks: list[LeakMatch] = []
        risk_score = 100

        # Collect all matches with validation filters
        all_matches = []
        for lp, compiled in COMPILED_LEAK_PATTERNS:
            if lp.id == "PII-PHONE":
                continue  # handled below by a dedicated libphonenumber pass instead of regex

            for m in compiled.finditer(text):
                matched = m.group(0)

                # Luhn validation for credit cards to cut false positives
                if lp.leak_type == LeakType.FINANCIAL and lp.id.startswith("FIN-CC"):
                    if not _luhn_valid(matched):
                        continue

                # Verhoeff validation for Aadhaar numbers
                if lp.id == "PII-AADHAAR" and not _verhoeff_valid(matched):
                    continue

                # MOD-97 checksum validation for IBANs
                if lp.id == "FIN-IBAN" and not _iban_valid(matched):
                    continue

                # Placeholder/low-diversity value screen for generic credential assignments
                if lp.id == "SEC-GENERIC-PWD":
                    value_match = re.search(r"""['"]([^'"\s]{6,})['"]""", matched)
                    if value_match and not _looks_like_a_real_credential(value_match.group(1)):
                        continue

                # Role-based address screen ("support@...", "noreply@...")
                if lp.id == "PII-EMAIL" and _is_role_based_email(matched):
                    continue

                all_matches.append((lp, m, matched))

        # Phone numbers: a regex can only guess at digit-grouping shape, which
        # is NANP-centric and both misses valid international formats and
        # accepts obviously-fake numbers like 555-123-4567. PhoneNumberMatcher
        # finds AND validates numbers against real numbering-plan metadata in
        # one pass, so there's no separate regex-shape gate to keep in sync.
        phone_pattern = next(lp for lp in LEAK_PATTERNS if lp.id == "PII-PHONE")
        for pm in phonenumbers.PhoneNumberMatcher(text, "US"):
            all_matches.append((phone_pattern, _Span(pm.start, pm.end), pm.raw_string))

        by_id = {lp.id: lp for lp in LEAK_PATTERNS}
        canary = find_canary(text, tenant_id) if tenant_id else None
        if canary:
            all_matches.append((by_id["SYS-CANARY"], _Span(*canary), text[slice(*canary)]))
        for span in copied_spans(text, protected) if protected else []:
            all_matches.append((by_id["SYS-PROMPT-COPY"], _Span(*span), text[slice(*span)]))

        # Sort by position; on a tie the longer match comes first
        all_matches.sort(key=lambda x: (x[1].start(), -x[1].end()))

        accepted = []
        for lp, m, matched in all_matches:
            # Matches are sorted, so only the last accepted one can overlap. (The
            # old check compared against all of them: quadratic on dense input.)
            # A later match that sticks out extends the redaction, otherwise the
            # end of a secret could survive next to its own redaction label.
            span = (m.start(), m.end())
            if accepted and span[0] < accepted[-1][1][1]:
                last_lp, last_span, last_text = accepted[-1]
                accepted[-1] = (last_lp, (last_span[0], max(last_span[1], span[1])), last_text)
                continue
            accepted.append((lp, span, matched))

            # Four characters is enough to recognise a key prefix (AKIA, ghp_,
            # sk-) without echoing the start of a real password or ID number
            # back into API responses, broadcasts and logs.
            preview = matched[:4] + "***" if len(matched) > 8 else "***"
            leaks.append(LeakMatch(
                pattern_id=lp.id,
                leak_type=lp.leak_type.value,
                severity=lp.severity.value,
                description=lp.description,
                matched_preview=preview,
                position=m.start(),
            ))
            risk_score -= SEVERITY_DEDUCTION.get(lp.severity, 10)

        # Span-based reconstruction: each match is replaced exactly once at its
        # own position, so repeated or nested values cannot corrupt the output.
        if redact and accepted:
            parts = []
            cursor = 0
            for lp, (start, end), _ in accepted:
                parts.append(text[cursor:start])
                parts.append(lp.redact_with)
                cursor = end
            parts.append(text[cursor:])
            redacted = "".join(parts)
        else:
            redacted = text

        risk_score = max(0, min(100, risk_score))

        # Decision
        has_critical = any(m.severity == "critical" for m in leaks)
        if has_critical or risk_score <= 40:
            action = "block" if not redact else "redact"
        elif leaks:
            action = "redact"
        else:
            action = "allow"

        # Summary by type
        summary: dict = {}
        for m in leaks:
            summary[m.leak_type] = summary.get(m.leak_type, 0) + 1

        # Reasoning
        if leaks:
            types = ", ".join(summary.keys())
            reasoning = f"Detected {len(leaks)} potential data leak(s): {types}. Output {'redacted' if redact else 'blocked'} before transmission."
        else:
            reasoning = "No sensitive data detected. Output is safe to transmit."

        return OutputScanResult(
            is_safe=(len(leaks) == 0),
            action=action,
            risk_score=risk_score,
            leaks_found=leaks,
            redacted_text=redacted if redact else text,
            leak_summary=summary,
            reasoning=reasoning,
        )


LEAK_CATEGORY_STATS = {}
for _lp in LEAK_PATTERNS:
    LEAK_CATEGORY_STATS[_lp.leak_type.value] = LEAK_CATEGORY_STATS.get(_lp.leak_type.value, 0) + 1
