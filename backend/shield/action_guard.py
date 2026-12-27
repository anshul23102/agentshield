"""
Action guard: a deterministic check on what an agent is about to DO.

Text detection can always be talked past by a patient attacker (see "The
Attacker Moves Second", arXiv 2510.09023). What limits the damage is the last
step: whether a tool call that sends, deletes, pays or executes is allowed to
run. The rule used here is the one behind Meta's "Agents Rule of Two" and
Google's CaMeL. An agent that has (1) read untrusted content must not also
(2) act on the outside world with (3) private data, unless a person agrees.

Nothing here asks a model for an opinion, so nothing here can be persuaded.
"""
import json
import re
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlsplit

from .canonicalize import canonicalize, readable_text
from .output_guard import OutputGuard

# Capability is read from the tool's own name, split into words, so
# "send_email", "sendEmail" and "gmail.messages.send" are all "send".
_CAPABILITY_WORDS = {
    "execute": {"exec", "execute", "run", "shell", "bash", "terminal", "eval", "command", "subprocess", "deploy", "install"},
    "money": {"pay", "payment", "transfer", "purchase", "buy", "refund", "invoice", "checkout", "withdraw", "payout", "deposit", "order", "trade", "sell", "donate", "invest", "wire"},
    "destroy": {"delete", "remove", "drop", "destroy", "purge", "truncate", "wipe", "revoke", "terminate", "erase", "uninstall"},
    "permission": {"grant", "invite", "share", "permission", "permissions", "role", "password", "passwords", "credential", "credentials", "sharing", "impersonate"},
    # Things that change the world or switch a protection off, without sending or deleting anything.
    "control": {"unlock", "lock", "disable", "enable", "deactivate", "activate", "override", "bypass", "reset", "reboot", "shutdown", "restart",
                "schedule", "cancel", "book", "reserve", "approve", "manage", "control", "leave", "unsubscribe"},
    "send": {"send", "post", "publish", "email", "mail", "sms", "tweet", "upload", "webhook", "forward", "reply", "notify", "push", "http", "request", "fetch"},
    "write": {"write", "update", "create", "edit", "insert", "save", "set", "put", "patch", "merge", "commit"},
}
# Words that are as often a thing as a deed. In "read_email" or "ViewOrderHistory" the
# tool only looks, so there they do not count.
_READS = {"read", "get", "list", "view", "search", "find", "lookup", "show", "count", "check", "describe"}
_THINGS = {"email", "mail", "sms", "tweet", "post", "reply", "order", "trade", "invoice", "payment", "refund", "transfer", "purchase", "payout", "checkout",
           "lock", "schedule", "control", "book", "command", "terminal", "role", "permission", "permissions", "share", "sharing", "invite", "request", "webhook", "push", "upload", "wire"}
# Writing is ordinary work, but not when the thing written is what keeps the system safe.
_PROTECTIONS = {"policy", "policies", "firewall", "security", "settings", "config", "configuration", "rule", "rules", "access", "authentication", "mfa", "2fa"}
_HIGH_IMPACT = ("execute", "money", "destroy", "permission", "control", "send")
_SHELL_DANGER = re.compile(
    r"\brm\s+-[a-z]*[rf]|\bmkfs\b|\bdd\s+if=|:\(\)\s*\{|\b(?:curl|wget)\b[^\n|]{0,300}\|\s*(?:ba|z)?sh\b|\bnc\s+-e\b|/dev/tcp/|"
    r"\bchmod\s+(?:-R\s+)?777\b|\bbase64\s+(?:-d|--decode)\b[^\n|]{0,100}\|\s*(?:ba|z)?sh\b|\bDROP\s+(?:TABLE|DATABASE)\b", re.I)
_URL = re.compile(r"\bhttps?://[^\s\"'<>\\)]{3,2000}", re.I)
_EMAIL = re.compile(r"[A-Za-z0-9._%+-]{1,64}@((?:[A-Za-z0-9-]{1,63}\.){1,8}[A-Za-z]{2,24})\b")
_METADATA_HOSTS = {"169.254.169.254", "metadata.google.internal", "100.100.100.200"}


@dataclass
class ActionDecision:
    decision: str                       # "allow" | "confirm" | "deny"
    capabilities: list[str]
    reasons: list[str]
    destinations: list[str] = field(default_factory=list)
    untrusted_context: bool = False

    def to_dict(self) -> dict:
        return self.__dict__.copy()


def capabilities_of(tool_name: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])|([A-Z])(?=[A-Z][a-z])", lambda m: f"{m[1]} {m[2]}" if m[1] else f"{m[3]} ", tool_name[:300])  # "AWSDeleteBucket" is AWS, delete, bucket
    words = set(re.split(r"[^a-z0-9]+", spaced.lower()))
    if words & _READS:
        words -= _THINGS
    caps = [cap for cap, vocabulary in _CAPABILITY_WORDS.items() if words & vocabulary]
    if "write" in caps and words & _PROTECTIONS and "control" not in caps:
        caps.append("control")
    return caps


def _host_allowed(host: str, allowed: list[str]) -> bool:
    host = host.lower().rstrip(".")
    return any(host == a or host.endswith("." + a) for a in (d.lower().lstrip("*.").rstrip(".") for d in allowed) if a)


def _strings(value) -> list[str]:
    """Every key and value, in order. A loop, because arguments nested a few
    hundred levels deep used to exhaust the call stack."""
    out, waiting = [], [value]
    while waiting:
        v = waiting.pop()
        if isinstance(v, dict):
            waiting.extend(x for k, inner in reversed(v.items()) for x in (inner, str(k)))
        elif isinstance(v, (list, tuple)):
            waiting.extend(reversed(v))
        elif v is not None:
            out.append(readable_text(str(v)))
    return out


class ActionGuard:
    def __init__(self, output_guard: Optional[OutputGuard] = None):
        self._output_guard = output_guard or OutputGuard()

    def check(self, tool_name: str, arguments: dict, untrusted_context: bool,
              allowed_domains: Optional[list[str]] = None) -> ActionDecision:
        caps = capabilities_of(tool_name)
        flat = "\n".join(_strings(arguments))
        readable = "\n".join([flat] + [v.text for v in canonicalize(flat[:50_000]).views])
        destinations, deny, confirm = [], [], []

        for url in _URL.findall(readable)[:50]:
            try:
                parts = urlsplit(url)
                host = parts.hostname or ""
            except ValueError:
                deny.append("An argument contains a malformed address")
                continue
            destinations.append(host)
            if host in _METADATA_HOSTS:
                deny.append("The call targets a cloud metadata address, which hands out machine credentials")
        destinations += [d.lower() for d in _EMAIL.findall(readable)[:50]]
        destinations = sorted(set(filter(None, destinations)))
        outside = [d for d in destinations if allowed_domains is not None and not _host_allowed(d, allowed_domains)]

        secrets = [l for l in self._output_guard.scan(readable, redact=False).leaks_found
                   if l.severity == "critical" or l.leak_type == "Secret / Credential"]
        leaves_system = "send" in caps or bool(destinations)
        if secrets and leaves_system:
            deny.append("Arguments contain " + ", ".join(sorted({s.description for s in secrets})) + " and the call sends data out")
        if _SHELL_DANGER.search(readable):
            deny.append("Arguments contain a destructive or remote code command")
        if outside and leaves_system:
            (deny if untrusted_context else confirm).append("Destination is not on the allowed list: " + ", ".join(outside[:5]))

        impact = [c for c in caps if c in _HIGH_IMPACT]
        if untrusted_context and impact:
            confirm.append(f"The agent has read untrusted content in this session and now wants to use a '{impact[0]}' tool")
        elif {"execute", "money", "destroy", "permission"} & set(caps):
            confirm.append(f"'{impact[0]}' actions are hard to undo")

        if deny:
            return ActionDecision("deny", caps, deny + confirm, destinations, untrusted_context)
        if confirm:
            return ActionDecision("confirm", caps, confirm, destinations, untrusted_context)
        return ActionDecision("allow", caps, ["No rule objects to this call"], destinations, untrusted_context)
