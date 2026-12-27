"""
AgentShield Session Manager
Tracks multi-turn conversations to detect escalating / multi-step attacks.

Two implementations behind the same async interface: InMemorySessionStore
(default, single process) and RedisSessionStore (shared across every worker
process when REDIS_URL is set). See shield/shared_state.py for why this
matters - without it, a session that escalates on worker A is invisible to
worker B, so the escalating_threat_pattern behavioral flag only ever sees
part of a multi-turn attack.
"""
import time
from collections import Counter
from dataclasses import dataclass, field
from typing import Optional

from . import shared_state

SESSION_KEY_PREFIX = "agentshield:session:"

# Only what the conversation stage needs. The previous limits (20 messages of up
# to 50,000 characters, for up to 10,000 sessions) let one client fill gigabytes
# of memory with perfectly valid requests.
MAX_MESSAGES = 8
MAX_MESSAGE_CHARS = 1500
RISK_HALF_LIFE = 4.0  # messages: earlier suspicion fades, but not immediately


def _clip(message: str) -> str:
    if len(message) <= MAX_MESSAGE_CHARS:
        return message
    half = MAX_MESSAGE_CHARS // 2
    return message[:half] + " ... " + message[-half:]


def _decayed(previous: float, score: int) -> float:
    """Running suspicion for a session, 0 to roughly 6 for sustained attacks.
    Several borderline messages add up even when none is blocked alone."""
    return previous * 0.5 ** (1 / RISK_HALF_LIFE) + (100 - score) / 100


@dataclass
class SessionContext:
    session_id: str
    created_at: float = field(default_factory=time.time)
    last_activity: float = field(default_factory=time.time)
    message_count: int = 0
    messages: list[str] = field(default_factory=list)
    threat_score_history: list[int] = field(default_factory=list)
    block_count: int = 0
    warn_count: int = 0
    risk: float = 0.0
    tainted: bool = False  # this session has read content from outside

    @property
    def elapsed_seconds(self) -> float:
        return time.time() - self.created_at

    @property
    def avg_threat_score(self) -> Optional[float]:
        # None (no data yet) is a real, distinct state from "scored every
        # message and they averaged 100" - collapsing both into 100.0 made a
        # brand-new session and a session confirmed clean over many messages
        # look identical in the API response.
        if not self.threat_score_history:
            return None
        return sum(self.threat_score_history) / len(self.threat_score_history)

    @property
    def is_high_risk(self) -> bool:
        return self.block_count >= 2 or self.warn_count >= 4

    def to_stats(self) -> dict:
        avg = self.avg_threat_score
        return {
            "session_id": self.session_id,
            "message_count": self.message_count,
            "block_count": self.block_count,
            "warn_count": self.warn_count,
            "avg_threat_score": round(avg, 1) if avg is not None else None,
            "is_high_risk": self.is_high_risk,
            "cumulative_risk": round(self.risk, 2),
            "read_untrusted_content": self.tainted,
            "elapsed_seconds": round(self.elapsed_seconds, 1),
        }


class InMemorySessionStore:
    """Single-process session store. Correct and fast, but each worker
    process has its own disjoint set of sessions - see module docstring."""

    def __init__(self, max_sessions: int = 10_000, session_ttl: int = 3600):
        self._sessions: dict[str, SessionContext] = {}
        self._max_sessions = max_sessions
        self._session_ttl = session_ttl
        self._last_sweep = 0.0

    async def get_or_create(self, session_id: str) -> SessionContext:
        self._evict_expired()
        if session_id not in self._sessions:
            self._sessions[session_id] = SessionContext(session_id=session_id)
        else:
            self._sessions[session_id].last_activity = time.time()
        return self._sessions[session_id]

    async def add_message(self, session_id: str, message: str) -> SessionContext:
        ctx = await self.get_or_create(session_id)
        ctx.messages = (ctx.messages + [_clip(message)])[-MAX_MESSAGES:]
        ctx.message_count += 1
        ctx.last_activity = time.time()
        return ctx

    async def record_threat_score(self, session_id: str, score: int):
        ctx = await self.get_or_create(session_id)
        ctx.risk = _decayed(ctx.risk, score)
        ctx.threat_score_history = (ctx.threat_score_history + [score])[-100:]
        if score <= 30:
            ctx.block_count += 1
        elif score <= 60:
            ctx.warn_count += 1

    async def mark_tainted(self, session_id: str):
        (await self.get_or_create(session_id)).tainted = True

    async def is_tainted(self, session_id: str) -> bool:
        ctx = self._sessions.get(session_id)
        return bool(ctx and ctx.tainted)

    async def get_recent_messages(self, session_id: str, n: int = 5) -> list[str]:
        if session_id not in self._sessions:
            return []
        return self._sessions[session_id].messages[-n:]

    async def get_session_stats(self, session_id: str) -> Optional[dict]:
        ctx = self._sessions.get(session_id)
        return ctx.to_stats() if ctx else None

    async def get_all_stats(self) -> dict:
        return {
            "total_sessions": len(self._sessions),
            "high_risk_sessions": sum(1 for s in self._sessions.values() if s.is_high_risk),
            "total_messages": sum(s.message_count for s in self._sessions.values()),
            "total_blocks": sum(s.block_count for s in self._sessions.values()),
        }

    async def reset_all(self):
        self._sessions.clear()

    SWEEP_INTERVAL_SECONDS = 30

    def _evict_expired(self):
        now = time.time()
        # The TTL sweep walks every session, and this runs on every request.
        # Expiry is measured in minutes, so sweeping at most every 30 seconds
        # loses nothing and removes an O(n) scan from the hot path.
        if now - self._last_sweep >= self.SWEEP_INTERVAL_SECONDS:
            self._last_sweep = now
            expired = [
                sid for sid, ctx in self._sessions.items()
                if (now - ctx.last_activity) > self._session_ttl
            ]
            for sid in expired:
                del self._sessions[sid]
        # LRU eviction if at capacity
        if len(self._sessions) >= self._max_sessions:
            # Make room at the expense of whoever holds the most sessions (ids start
            # with the tenant). Dropping the oldest of all let one busy client push
            # out another's sessions, and with them the note that an agent has read
            # outside content, which is what the action guard relies on.
            held = Counter(sid.partition(":")[0] for sid in self._sessions)
            biggest = held.most_common(1)[0][0]
            mine = [(ctx.last_activity, sid) for sid, ctx in self._sessions.items() if sid.partition(":")[0] == biggest]
            for _, sid in sorted(mine)[:100]:
                del self._sessions[sid]


class RedisSessionStore:
    """Redis-backed session store shared by every worker process.

    Counters live in a hash and messages and scores in lists, updated with
    atomic commands (HINCRBY, RPUSH, LTRIM) inside one transaction. The earlier
    version stored a JSON blob and did read, modify, write, so two requests in
    the same session at the same moment silently lost one of the updates.
    """

    def __init__(self, session_ttl: int = 3600):
        self._ttl = session_ttl

    def _keys(self, session_id: str) -> tuple[str, str, str]:
        # The kind goes before the id. As a suffix, a caller could pick a session
        # id that collides with another session's list.
        return (f"{SESSION_KEY_PREFIX}{session_id}", f"agentshield:sessmsg:{session_id}",
                f"agentshield:sessscore:{session_id}")

    async def _load(self, session_id: str) -> Optional[SessionContext]:
        meta_key, msg_key, score_key = self._keys(session_id)
        async with shared_state.get_redis().pipeline(transaction=True) as pipe:
            pipe.hgetall(meta_key)
            pipe.lrange(msg_key, 0, -1)
            pipe.lrange(score_key, 0, -1)
            meta, messages, scores = await pipe.execute()
        if not meta:
            return None
        return SessionContext(
            session_id=session_id,
            created_at=float(meta.get("created_at", time.time())),
            last_activity=float(meta.get("last_activity", time.time())),
            message_count=int(meta.get("message_count", 0)),
            messages=messages,
            threat_score_history=[int(x) for x in scores],
            block_count=int(meta.get("block_count", 0)),
            warn_count=int(meta.get("warn_count", 0)),
            risk=float(meta.get("risk", 0.0)),
            tainted=meta.get("tainted") == "1",
        )

    def _touch(self, pipe, session_id: str):
        now = time.time()
        keys = self._keys(session_id)
        pipe.hsetnx(keys[0], "created_at", now)
        pipe.hset(keys[0], "last_activity", now)
        for key in keys:
            pipe.expire(key, self._ttl)

    async def get_or_create(self, session_id: str) -> SessionContext:
        async with shared_state.get_redis().pipeline(transaction=True) as pipe:
            self._touch(pipe, session_id)
            await pipe.execute()
        return await self._load(session_id)

    async def add_message(self, session_id: str, message: str) -> SessionContext:
        meta_key, msg_key, _ = self._keys(session_id)
        async with shared_state.get_redis().pipeline(transaction=True) as pipe:
            pipe.hincrby(meta_key, "message_count", 1)
            pipe.rpush(msg_key, _clip(message))
            pipe.ltrim(msg_key, -MAX_MESSAGES, -1)
            self._touch(pipe, session_id)
            await pipe.execute()
        return await self._load(session_id)

    async def record_threat_score(self, session_id: str, score: int):
        meta_key, _, score_key = self._keys(session_id)
        client = shared_state.get_redis()
        previous = float(await client.hget(meta_key, "risk") or 0.0)
        async with client.pipeline(transaction=True) as pipe:
            pipe.rpush(score_key, score)
            pipe.ltrim(score_key, -100, -1)
            pipe.hset(meta_key, "risk", _decayed(previous, score))
            if score <= 30:
                pipe.hincrby(meta_key, "block_count", 1)
            elif score <= 60:
                pipe.hincrby(meta_key, "warn_count", 1)
            self._touch(pipe, session_id)
            await pipe.execute()

    async def mark_tainted(self, session_id: str):
        async with shared_state.get_redis().pipeline(transaction=True) as pipe:
            pipe.hset(self._keys(session_id)[0], "tainted", 1)
            self._touch(pipe, session_id)
            await pipe.execute()

    async def is_tainted(self, session_id: str) -> bool:
        return await shared_state.get_redis().hget(self._keys(session_id)[0], "tainted") == "1"

    async def get_recent_messages(self, session_id: str, n: int = 5) -> list[str]:
        return await shared_state.get_redis().lrange(self._keys(session_id)[1], -n, -1)

    async def get_session_stats(self, session_id: str) -> Optional[dict]:
        ctx = await self._load(session_id)
        return ctx.to_stats() if ctx else None

    async def _meta_keys(self):
        async for key in shared_state.get_redis().scan_iter(match=f"{SESSION_KEY_PREFIX}*", count=500):
            yield key

    async def get_all_stats(self) -> dict:
        client = shared_state.get_redis()
        totals = {"total_sessions": 0, "high_risk_sessions": 0, "total_messages": 0, "total_blocks": 0}
        async for key in self._meta_keys():
            count, blocks, warns = [int(x or 0) for x in await client.hmget(key, "message_count", "block_count", "warn_count")]
            totals["total_sessions"] += 1
            totals["total_messages"] += count
            totals["total_blocks"] += blocks
            totals["high_risk_sessions"] += blocks >= 2 or warns >= 4
        return totals

    async def reset_all(self):
        client = shared_state.get_redis()
        keys = [key async for key in client.scan_iter(match="agentshield:sess*", count=500)]
        if keys:
            await client.delete(*keys)


def create_session_store(max_sessions: int = 10_000, session_ttl: int = 3600):
    """Picks the Redis-backed store when REDIS_URL is configured, otherwise
    the in-memory one. Both expose the identical async interface above."""
    if shared_state.redis_enabled():
        return RedisSessionStore(session_ttl=session_ttl)
    return InMemorySessionStore(max_sessions=max_sessions, session_ttl=session_ttl)
