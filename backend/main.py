"""
AgentShield: real-time security middleware for agent systems.
FastAPI backend with WebSocket support for live dashboard updates.
"""

import asyncio
import bisect
import json
import logging
import os
import random
import secrets
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Annotated, Literal, Optional

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, BackgroundTasks, HTTPException, Request, Header, Depends
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.templating import Jinja2Templates
from pydantic import AfterValidator, BaseModel, Field
from dotenv import load_dotenv

from shield import ThreatDetector
from shield.patterns import ATTACK_PATTERNS, ThreatCategory, ThreatLevel, CATEGORY_STATS, LEVEL_STATS
from shield.output_guard import OutputGuard, LEAK_PATTERNS, LEAK_CATEGORY_STATS
from shield.auth import require_api_key, ApiKeyRecord, create_api_key
from shield.action_guard import ActionGuard
from shield.canonicalize import readable_text
from shield.leak_tripwires import mint_canary
from shield.detector import STAGES
from shield import shared_state
from demo_data import DEMO_ATTACKS, DEMO_LEAKS, TRAFFIC, TRAFFIC_OUTPUTS
from database import db as db_module
from database.db import (
    log_event, log_leak, get_recent_events, get_analytics, init_db, close_pool, get_db_conn,
    purge_expired_events, EVENT_RETENTION_DAYS, EVENT_CLEANUP_INTERVAL_SECONDS,
    list_api_keys, revoke_api_key, count_active_demo_keys, purge_expired_demo_keys,
)

# ── Global state ─────────────────────────────────────────────────────────────

load_dotenv()

# Structured logging instead of bare print() - everywhere else in the backend
# had already moved to this (see shield/input_redactor.py); main.py itself
# was the one holdout, with no levels and no way to filter by severity in a
# real log aggregation pipeline (Datadog, CloudWatch, etc.).
logging.basicConfig(
    level=os.getenv("AGENTSHIELD_LOG_LEVEL", "INFO").upper(),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
)
logger = logging.getLogger(__name__)

ws_clients: dict[WebSocket, str] = {}  # websocket -> tenant_id (API key id)
event_queue: asyncio.Queue = asyncio.Queue(maxsize=1000)

admin_settings = {
    "demo_traffic_enabled": os.getenv("AGENTSHIELD_DEMO_TRAFFIC", "false").lower() == "true"
}

MAX_INSPECT_CHARS = int(os.getenv("AGENTSHIELD_MAX_INSPECT_CHARS", "50000"))
MAX_OUTPUT_SCAN_CHARS = int(os.getenv("AGENTSHIELD_MAX_OUTPUT_SCAN_CHARS", "100000"))
MAX_BATCH_ITEMS = int(os.getenv("AGENTSHIELD_MAX_BATCH_ITEMS", "50"))
# The largest a legitimate request body can be (batch inspect: up to
# MAX_BATCH_ITEMS texts at MAX_INSPECT_CHARS each), tripled for JSON
# structure/escaping overhead and multi-byte UTF-8. Rejected by Content-Length
# before the body is ever read, not after Pydantic has already buffered it
# into memory - that's the actual gap this closes, since the per-field char
# limits above only run *after* the full request body is parsed.
MAX_BODY_BYTES = int(os.getenv(
    "AGENTSHIELD_MAX_BODY_BYTES",
    str(max(MAX_OUTPUT_SCAN_CHARS, MAX_BATCH_ITEMS * MAX_INSPECT_CHARS) * 3),
))
MAX_WS_CLIENTS = int(os.getenv("AGENTSHIELD_MAX_WS_CLIENTS", "200"))
# Without this, a single API key (buggy client, or a deliberately hostile
# one) could open connections up to the entire global cap and lock out every
# other tenant's live dashboard - there was no per-tenant limit at all before.
MAX_WS_CLIENTS_PER_TENANT = int(os.getenv("AGENTSHIELD_MAX_WS_CLIENTS_PER_TENANT", "20"))
RATE_LIMIT_PER_MINUTE = int(os.getenv("AGENTSHIELD_RATE_LIMIT_PER_MINUTE", "120"))
ALLOWED_ORIGINS = [o.strip() for o in os.getenv("AGENTSHIELD_ALLOWED_ORIGINS", "*").split(",")]

# "production" changes exactly one behaviour that matters for security: the
# process never prints or persists a secret it generated itself (see
# _load_or_create_admin_key and _ensure_bootstrap_api_key). A hosted log
# stream is not a safe place for an admin key.
IS_PRODUCTION = os.getenv("AGENTSHIELD_ENV", "development").lower() == "production"

# Public demo mode (off by default). When on, anyone can mint a short-lived,
# tightly rate-limited key through POST /api/demo/session, so a public site can
# be interactive without shipping any real secret in its JavaScript. Every demo
# key is its own tenant: visitors never see each other's data.
PUBLIC_DEMO = os.getenv("AGENTSHIELD_PUBLIC_DEMO", "false").lower() == "true"
DEMO_KEY_TTL_SECONDS = int(os.getenv("AGENTSHIELD_DEMO_KEY_TTL_SECONDS", "3600"))
DEMO_RATE_LIMIT_PER_MINUTE = int(os.getenv("AGENTSHIELD_DEMO_RATE_LIMIT_PER_MINUTE", "30"))
DEMO_MAX_ACTIVE_KEYS = int(os.getenv("AGENTSHIELD_DEMO_MAX_ACTIVE_KEYS", "300"))
DEMO_MINT_PER_MINUTE = int(os.getenv("AGENTSHIELD_DEMO_MINT_PER_MINUTE", "20"))
DEMO_MINT_PER_IP_PER_HOUR = int(os.getenv("AGENTSHIELD_DEMO_MINT_PER_IP_PER_HOUR", "10"))
# Shared ceiling on LLM calls made on behalf of ALL demo visitors combined, so
# a public demo can never burn through the owner's free provider quota.
DEMO_LLM_CALLS_PER_HOUR = int(os.getenv("AGENTSHIELD_DEMO_LLM_CALLS_PER_HOUR", "60"))

# Only trust this many hops of X-Forwarded-For, counted from the right (closest
# to us). 0 (default) means "trust nothing but the direct socket peer" - the
# safe default when there's no reverse proxy in front of this process. Set to
# 1 behind a single trusted proxy (Render, most standard nginx setups), etc.
TRUSTED_PROXY_COUNT = int(os.getenv("AGENTSHIELD_TRUSTED_PROXY_COUNT", "0"))

DATA_DIR = Path(__file__).parent / "data"


def _load_or_create_admin_key() -> str:
    """Admin routes always require a real key now - there is no 'open when
    unset' mode anymore. If none is configured, one is generated once and
    persisted locally so it survives restarts, and printed to the console."""
    env_key = os.getenv("AGENTSHIELD_ADMIN_KEY", "")
    if env_key:
        return env_key
    if IS_PRODUCTION:
        # Printing a generated secret to a hosted log stream leaks it to anyone
        # with log access (this happened: a Render build log showed the key in
        # plain text). So in production an unset key means the admin API is
        # simply disabled: a random value nobody is ever told.
        logger.warning(
            "AGENTSHIELD_ADMIN_KEY is not set: the admin API is disabled for this process. "
            "Set it as a secret environment variable to enable admin routes."
        )
        return secrets.token_urlsafe(32)
    DATA_DIR.mkdir(parents=True, exist_ok=True)
    admin_key_file = DATA_DIR / ".admin_key"
    if admin_key_file.exists():
        return admin_key_file.read_text().strip()
    generated = secrets.token_urlsafe(24)
    admin_key_file.write_text(generated)
    logger.warning("No AGENTSHIELD_ADMIN_KEY set. Generated one and saved it to %s", admin_key_file)
    logger.warning("Admin key: %s", generated)
    return generated


ADMIN_KEY = _load_or_create_admin_key()


# ── Rate limiter ──────────────────────────────────────────────────────────────
# Two backends: a Redis-backed distributed limiter (survives restarts, correct
# across multiple worker processes) when REDIS_URL is set, falling back to an
# in-memory sliding window otherwise. Either way, the limiter is keyed by the
# caller's authenticated API key id, not by IP/X-Forwarded-For - an
# unauthenticated header is trivially spoofable and gets a client nothing but
# a fresh in-memory bucket; a fresh identity now requires a fresh, admin-issued
# API key, which is the actual choke point.

REDIS_URL = os.getenv("REDIS_URL", "")
_distributed_limiter = None
_rate_limit_rule = None
_demo_rate_limit_rule = None

try:
    from limits import parse as _parse_rate_limit
    from limits.storage import storage_from_string as _storage_from_string
    from limits.strategies import MovingWindowRateLimiter

    _rate_limit_rule = _parse_rate_limit(f"{RATE_LIMIT_PER_MINUTE}/minute")
    _demo_rate_limit_rule = _parse_rate_limit(f"{DEMO_RATE_LIMIT_PER_MINUTE}/minute")
    if REDIS_URL:
        _distributed_limiter = MovingWindowRateLimiter(_storage_from_string(REDIS_URL))
except Exception as exc:  # pragma: no cover - exercised only when `limits`/redis aren't available
    logger.warning("Distributed rate limiting unavailable (%s); falling back to in-memory only.", exc)


class RateLimiter:
    """In-memory sliding-window limiter. Fallback when Redis isn't configured."""

    def __init__(self, limit: int, window_seconds: int = 60):
        self.limit = limit
        self.window = window_seconds
        self._hits: dict[str, list[float]] = {}
        self._last_sweep = time.time()

    def allow(self, client_id: str, cost: int = 1) -> bool:
        now = time.time()
        # Periodic sweep so idle clients don't accumulate forever
        if now - self._last_sweep > 300:
            cutoff = now - self.window
            self._hits = {
                k: [t for t in v if t > cutoff]
                for k, v in self._hits.items()
                if v and v[-1] > cutoff
            }
            self._last_sweep = now
        hits = self._hits.setdefault(client_id, [])
        cutoff = now - self.window
        expired = bisect.bisect_right(hits, cutoff)
        if expired:
            del hits[:expired]
        if len(hits) + cost > self.limit:
            return False
        hits.extend([now] * cost)
        return True


rate_limiter = RateLimiter(RATE_LIMIT_PER_MINUTE)
# Demo keys are anonymous, so they get a much lower per-key ceiling, plus three
# shared guards: how fast keys can be minted (globally and per client IP) and
# how many LLM calls demo traffic may make in total. In-memory on purpose: demo
# mode is meant for a single small instance.
demo_rate_limiter = RateLimiter(DEMO_RATE_LIMIT_PER_MINUTE)
demo_mint_limiter = RateLimiter(DEMO_MINT_PER_MINUTE, window_seconds=60)
demo_mint_ip_limiter = RateLimiter(DEMO_MINT_PER_IP_PER_HOUR, window_seconds=3600)
demo_llm_budget = RateLimiter(DEMO_LLM_CALLS_PER_HOUR, window_seconds=3600)


def _client_ip(request: Request) -> str:
    """Only honors X-Forwarded-For up to TRUSTED_PROXY_COUNT hops. With the
    default of 0, an untrusted client's XFF header is ignored entirely - it
    can claim to be any IP it likes and this simply won't listen."""
    if TRUSTED_PROXY_COUNT > 0:
        hops = [h.strip() for h in request.headers.get("x-forwarded-for", "").split(",") if h.strip()]
        if len(hops) >= TRUSTED_PROXY_COUNT:
            return hops[-TRUSTED_PROXY_COUNT]
    return request.client.host if request.client else "unknown"


async def check_rate_limit(request: Request, key: ApiKeyRecord, cost: int = 1):
    """`cost` is how many inspections the call is worth. A batch of 50 used to
    count as one request, which made the limit 50 times weaker than it looked."""
    # Primary identity: the authenticated key. Not spoofable by header games.
    identity = f"key:{key.id}"
    is_demo = getattr(key, "kind", "standard") == "demo"
    rule = _demo_rate_limit_rule if is_demo else _rate_limit_rule
    if _distributed_limiter is not None and rule is not None:
        try:
            # The limits library talks to Redis with blocking sockets, so it runs
            # in a worker thread and never stalls other requests.
            allowed = await asyncio.to_thread(_distributed_limiter.hit, rule, identity, cost=cost)
        except Exception as exc:
            logger.warning("Redis rate limiter failed (%s); using this process's own limiter.", type(exc).__name__)
        else:
            if not allowed:
                raise HTTPException(429, "Rate limit exceeded. Try again shortly.", headers={"Retry-After": "60"})
            return
    limiter = demo_rate_limiter if is_demo else rate_limiter
    if not limiter.allow(identity, cost):
        raise HTTPException(429, "Rate limit exceeded. Try again shortly.", headers={"Retry-After": "60"})


def require_admin(x_admin_key: Optional[str]):
    # secrets.compare_digest instead of `!=` - a plain string comparison
    # short-circuits on the first mismatched byte, which leaks the correct
    # key's length/prefix through response timing over many attempts.
    # Bytes, because it refuses to compare strings that are not plain ASCII.
    if not x_admin_key or not secrets.compare_digest(x_admin_key.encode(), ADMIN_KEY.encode()):
        raise HTTPException(403, "Invalid or missing admin key.")


async def admin_guard(x_admin_key: Optional[str] = Header(None)):
    """Admin routes declare this as a dependency, not a call inside the handler:
    FastAPI resolves dependencies before it validates the request body, so an
    unauthenticated caller gets a 403 and never even reaches validation."""
    require_admin(x_admin_key)


def _scoped_session_id(key: ApiKeyRecord, session_id: str) -> str:
    """Namespaces session state by tenant so two different API keys can never
    collide on the same session_id string - closes the cross-tenant session
    pollution / spoofed-trust-history gap."""
    return f"{key.id}:{session_id}"


async def demo_threat_generator():
    """Optional sample traffic for an empty dashboard. The texts are samples, the
    verdicts are not: each one goes through the same engine as real traffic
    (without the LLM judge, so it costs nothing). Marked source="demo"."""
    while True:
        try:
            await asyncio.sleep(random.randint(8, 14))
            if not admin_settings["demo_traffic_enabled"] or not ws_clients:
                continue
            session_id = f"demo_{random.randint(1000, 9999)}"
            if random.random() < 0.2:
                scan = await asyncio.to_thread(app.state.output_guard.scan, random.choice(TRAFFIC_OUTPUTS))
                if not scan.is_safe:
                    await broadcast({
                        "type": "leak_event", "action": scan.action, "risk_score": scan.risk_score,
                        "leak_count": len(scan.leaks_found), "leak_summary": scan.leak_summary,
                        "session_id": session_id, "timestamp": time.time(), "source": "demo",
                    })
                continue
            content_source, text = random.choice(TRAFFIC)
            result = await app.state.detector.inspect(text, skip_llm=True, source=content_source)
            await broadcast({
                "type": "threat_event", "input_preview": text[:200], **result.to_dict(), "session_id": session_id,
                "agent_name": "sample-agent", "timestamp": time.time(), "source": "demo",
            })
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Error in demo traffic generator")
            await asyncio.sleep(1)


# ── Lifespan ──────────────────────────────────────────────────────────────────

async def _ensure_bootstrap_api_key():
    """If no API keys exist yet, mint one so a fresh local setup still works
    end to end with zero manual config. The raw key is persisted to a local,
    gitignored file so start.sh / the frontend can pick it up automatically."""
    if os.getenv("AGENTSHIELD_AUTO_BOOTSTRAP_KEY", "true").lower() != "true":
        return
    if IS_PRODUCTION:
        return  # a printed bootstrap key is a development convenience, never a production one
    if await list_api_keys():
        return
    _key_id, raw_key = await create_api_key("bootstrap")
    # Beside the database the key belongs to. It used to go to the default data
    # folder always, so a run on another database replaced the working key there.
    bootstrap_file = db_module.DB_PATH.parent / ".bootstrap_api_key"
    bootstrap_file.write_text(raw_key)
    logger.warning("No API keys existed - created a bootstrap key for local development.")
    logger.warning("API key: %s", raw_key)
    logger.warning("Saved to %s", bootstrap_file)


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Detector/OutputGuard live on app.state, not as bare module globals -
    # this is the actual dependency-injection seam: tests (or a future
    # alternate implementation) can construct their own ThreatDetector and
    # assign it directly to app.state.detector before making requests,
    # instead of needing to monkeypatch module internals.
    app.state.detector = ThreatDetector()
    app.state.output_guard = OutputGuard()
    app.state.action_guard = ActionGuard(app.state.output_guard)
    # Warm up DB
    await init_db()
    await _ensure_bootstrap_api_key()
    # Start WebSocket broadcast worker
    task = asyncio.create_task(ws_broadcast_worker())
    # Start live traffic generator
    traffic_task = asyncio.create_task(demo_threat_generator())
    # Enforce event retention (was previously dead config - never called anywhere)
    retention_task = asyncio.create_task(retention_cleanup_worker())
    demo_task = None
    if PUBLIC_DEMO:
        demo_task = asyncio.create_task(demo_cleanup_worker())
        logger.info(
            "Public demo mode is ON: anyone can mint a %ds demo key (max %d active, %d requests/min each).",
            DEMO_KEY_TTL_SECONDS, DEMO_MAX_ACTIVE_KEYS, DEMO_RATE_LIMIT_PER_MINUTE,
        )
    # Cross-worker WebSocket fanout - only meaningful (and only started) when
    # REDIS_URL is set; a single worker already delivers its own broadcasts
    # locally without this.
    relay_task = None
    if shared_state.redis_enabled():
        relay_task = asyncio.create_task(redis_relay_worker())
        logger.info("REDIS_URL set - session state, LLM cache, WS tickets, "
                    "and broadcast fanout are now shared across all worker processes.")
    yield
    task.cancel()
    traffic_task.cancel()
    retention_task.cancel()
    if demo_task:
        demo_task.cancel()
    if relay_task:
        relay_task.cancel()
    await close_pool()


app = FastAPI(
    title="AgentShield API",
    description="Real-time security middleware for agent pipelines",
    version="2.0.0",
    lifespan=lifespan,
)

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)
app.add_middleware(GZipMiddleware, minimum_size=1024)


class BodySizeLimit:
    """Rejects oversized bodies, whether the size is declared up front or not.
    Checking only Content-Length let a chunked upload, which declares nothing,
    stream an unlimited body into memory."""

    def __init__(self, inner):
        self.inner = inner

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.inner(scope, receive, send)
        limit = MAX_BODY_BYTES
        declared = dict(scope["headers"]).get(b"content-length", b"")
        too_large = JSONResponse({"detail": f"Request body too large (max {limit:,} bytes)."}, status_code=413)
        if declared.isdigit() and int(declared) > limit:
            return await too_large(scope, receive, send)
        chunks, size = [], 0
        while not declared:  # nothing declared: count while buffering, stop at the limit
            message = await receive()
            if message["type"] != "http.request":
                return
            size += len(message.get("body", b""))
            if size > limit:
                return await too_large(scope, receive, send)
            chunks.append(message.get("body", b""))
            if not message.get("more_body"):
                break
        if declared:
            return await self.inner(scope, receive, send)
        replayed = False

        async def replay():
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": b"".join(chunks), "more_body": False}
            return await receive()

        await self.inner(scope, replay, send)


app.add_middleware(BodySizeLimit)


# ── Security response headers ────────────────────────────────────────────────
# A security product with no security headers on its own HTTP responses is a
# bad look and a real gap - none of this was set anywhere before. CSP allows
# 'unsafe-inline' for style only because root.html/status.html use plain
# <style> blocks with no build step; neither template has any <script> tag,
# so script-src stays locked to 'self' with no inline exception needed.
# X-XSS-Protection is deliberately NOT set - it's deprecated, removed from
# modern browsers, and OWASP now recommends omitting it entirely in favor of
# CSP rather than setting any value (including "0").
_SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; script-src 'self'; frame-ancestors 'none'",
    # Ignored by browsers over plain HTTP, so safe to always send rather than
    # branch on request.url.scheme (which a reverse proxy can misreport anyway).
    "Strict-Transport-Security": "max-age=63072000; includeSubDomains",
}

# FastAPI's built-in /docs and /redoc load Swagger UI/ReDoc's JS+CSS from
# jsdelivr's CDN by default (see fastapi.openapi.docs.get_swagger_ui_html) -
# the global CSP above would silently break those pages. Scoped exactly to
# that one CDN host, not a wildcard, rather than exempting these routes from
# CSP entirely. 'unsafe-inline' on script-src is unavoidable here specifically
# (verified live, not assumed): FastAPI's docs HTML embeds an inline <script>
# that calls SwaggerUIBundle(...) with the page's config, so the strict
# nonce/hash-free policy silently blocked the whole page from initializing.
_DOCS_PATHS = {"/docs", "/redoc"}
_DOCS_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline' https://cdn.jsdelivr.net; "
    "img-src 'self' data: https://fastapi.tiangolo.com; "
    "font-src 'self' data:; "
    "frame-ancestors 'none'"
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    for header, value in _SECURITY_HEADERS.items():
        response.headers[header] = value
    if request.url.path in _DOCS_PATHS:
        response.headers["Content-Security-Policy"] = _DOCS_CSP
    return response


@app.exception_handler(RequestValidationError)
async def invalid_request_handler(request: Request, exc: RequestValidationError):
    # The default handler echoes the rejected input. That repeats the caller's
    # data in the error, and for half a surrogate pair ("\\ud800") it cannot even
    # be encoded, which turned a bad request into a 500.
    detail = [{"type": e["type"], "loc": list(e["loc"]), "msg": e["msg"]} for e in exc.errors()]
    return JSONResponse(status_code=422, content={"detail": detail})


@app.exception_handler(Exception)
async def unhandled_exception_handler(request: Request, exc: Exception):
    # Never leak stack traces or internals to the client, but DO record them:
    # this handler used to swallow every unexpected error silently, which made
    # a production failure impossible to diagnose from the logs.
    logger.error(
        "Unhandled exception on %s %s", request.method, request.url.path,
        exc_info=(type(exc), exc, exc.__traceback__),
    )
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


# ── Dependency injection ──────────────────────────────────────────────────────
# Route handlers take these via Depends() rather than reaching for a bare
# module-level global, so a test (or a future alternate implementation) can
# swap app.state.detector / app.state.output_guard without monkeypatching
# main's module internals.

def get_detector(request: Request) -> ThreatDetector:
    return request.app.state.detector


def get_output_guard(request: Request) -> OutputGuard:
    return request.app.state.output_guard


# ── WebSocket broadcast ───────────────────────────────────────────────────────
# ws_clients maps each open connection to the tenant (API key id) it
# authenticated as. broadcast() with a tenant_id only reaches that tenant's
# own connections - this is what stops one caller from watching another
# caller's live feed of inspected prompts. tenant_id=None (used only for the
# synthetic demo generator) is delivered to everyone, since that content is
# fabricated filler, never real inspected traffic.
#
# event_queue only ever holds events destined for THIS worker's own local
# clients. With multiple uvicorn workers behind a load balancer, a client
# connected to worker B would never see an event broadcast because of a
# request that landed on worker A - broadcast()/redis_relay_worker() below
# close that gap when REDIS_URL is set, via pub/sub fanout to every worker.

REDIS_EVENTS_CHANNEL = "agentshield:events"


async def ws_broadcast_worker():
    while True:
        try:
            event, tenant_id = await event_queue.get()
            message = json.dumps(event)
            dead = []
            for ws, ws_tenant in list(ws_clients.items()):
                if tenant_id is not None and ws_tenant != tenant_id:
                    continue
                try:
                    # One stalled browser must not hold up everyone else's feed.
                    await asyncio.wait_for(ws.send_text(message), timeout=2.0)
                except Exception:
                    dead.append(ws)
            for ws in dead:
                ws_clients.pop(ws, None)
        except asyncio.CancelledError:
            break
        except Exception:
            await asyncio.sleep(0.1)


async def broadcast(event: dict, tenant_id: Optional[str] = None):
    if shared_state.redis_enabled():
        try:
            await shared_state.get_redis().publish(
                REDIS_EVENTS_CHANNEL, json.dumps({"event": event, "tenant_id": tenant_id})
            )
            return
        except Exception:
            pass  # Redis hiccup: fall through to local-only delivery rather than drop the event
    try:
        event_queue.put_nowait((event, tenant_id))
    except asyncio.QueueFull:
        pass


async def redis_relay_worker():
    """Every worker subscribes to the same Redis channel, so a broadcast()
    call handled by ANY worker reaches every worker's own local WebSocket
    clients, not just the ones attached to whichever worker took the
    originating HTTP request. Only started when REDIS_URL is configured."""
    client = shared_state.get_redis()
    pubsub = client.pubsub()
    await pubsub.subscribe(REDIS_EVENTS_CHANNEL)
    try:
        async for message in pubsub.listen():
            if message.get("type") != "message":
                continue
            try:
                payload = json.loads(message["data"])
                event_queue.put_nowait((payload["event"], payload.get("tenant_id")))
            except (asyncio.QueueFull, json.JSONDecodeError, KeyError):
                continue
    except asyncio.CancelledError:
        pass
    finally:
        await pubsub.unsubscribe(REDIS_EVENTS_CHANNEL)
        await pubsub.close()


# ── Retention cleanup ─────────────────────────────────────────────────────────

async def retention_cleanup_worker():
    """Actually enforces AGENTSHIELD_EVENT_RETENTION_DAYS. Without this loop the
    config exists but nothing ever calls it, and threat_events grows forever."""
    while True:
        try:
            await asyncio.sleep(EVENT_CLEANUP_INTERVAL_SECONDS)
            deleted = await purge_expired_events()
            if deleted:
                logger.info("Retention: purged %d event(s) older than %dd", deleted, EVENT_RETENTION_DAYS)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Retention cleanup pass failed")
            await asyncio.sleep(5)


async def demo_cleanup_worker():
    """Removes expired demo sessions and everything they produced, so a
    visitor's prompts do not outlive their session. Expired keys are already
    rejected at authentication time; this is housekeeping and privacy."""
    while True:
        try:
            await asyncio.sleep(300)
            removed = await purge_expired_demo_keys()
            if removed:
                logger.info("Demo: removed %d expired demo session(s) and their data", removed)
        except asyncio.CancelledError:
            break
        except Exception:
            logger.exception("Demo cleanup pass failed")
            await asyncio.sleep(5)


# ── WebSocket tickets ─────────────────────────────────────────────────────────
# A browser's native WebSocket API cannot set custom headers, so a long-lived
# API key can't be attached to the handshake without sitting in the URL -
# where it would leak into browser history, referrers, and proxy logs. So an
# authenticated REST call exchanges a real API key for a short-lived,
# single-use ticket, and only the disposable ticket goes in the WS URL.

WS_TICKET_TTL_SECONDS = 60
WS_TICKET_KEY_PREFIX = "agentshield:wsticket:"
# In-memory fallback only; when REDIS_URL is set, tickets live in Redis so a
# ticket minted on worker A is still redeemable when the WS handshake lands
# on worker B (which a load balancer is free to do).
_local_ws_tickets: dict[str, tuple[str, float]] = {}


async def _mint_ws_ticket(tenant_id: str) -> str:
    ticket = secrets.token_urlsafe(24)
    if shared_state.redis_enabled():
        await shared_state.get_redis().set(f"{WS_TICKET_KEY_PREFIX}{ticket}", tenant_id, ex=WS_TICKET_TTL_SECONDS)
        return ticket
    now = time.time()
    expired = [t for t, (_, exp) in _local_ws_tickets.items() if exp < now]
    for t in expired:
        _local_ws_tickets.pop(t, None)
    _local_ws_tickets[ticket] = (tenant_id, now + WS_TICKET_TTL_SECONDS)
    return ticket


async def _consume_ws_ticket(ticket: str) -> Optional[str]:
    if shared_state.redis_enabled():
        client = shared_state.get_redis()
        key = f"{WS_TICKET_KEY_PREFIX}{ticket}"
        try:
            return await client.getdel(key)  # atomic single-use consumption (Redis >= 6.2)
        except AttributeError:  # older redis-py/server without GETDEL
            tenant_id = await client.get(key)
            if tenant_id:
                await client.delete(key)
            return tenant_id
    entry = _local_ws_tickets.pop(ticket, None)  # single-use: pop, don't peek
    if not entry:
        return None
    tenant_id, expires_at = entry
    if expires_at < time.time():
        return None
    return tenant_id


@app.post("/api/ws-ticket")
async def issue_ws_ticket(request: Request, key: ApiKeyRecord = Depends(require_api_key)):
    await check_rate_limit(request, key)
    ticket = await _mint_ws_ticket(key.id)
    return {"ticket": ticket, "expires_in": WS_TICKET_TTL_SECONDS}


@app.post("/api/demo/session")
async def create_demo_session(request: Request):
    """Public demo mode only. Mints a private, short-lived, low-limit API key so
    a public dashboard can work without any real secret in its JavaScript.
    Disabled (404) unless AGENTSHIELD_PUBLIC_DEMO=true."""
    if not PUBLIC_DEMO:
        raise HTTPException(404, "Public demo mode is not enabled on this server.")
    if not demo_mint_limiter.allow("global"):
        raise HTTPException(429, "Too many demo sessions are being created. Try again in a minute.")
    # Per-IP limiting is only trustworthy when we know how many proxies sit in
    # front of us (AGENTSHIELD_TRUSTED_PROXY_COUNT). Without that, every visitor
    # shares the proxy's address, so a per-IP cap would just throttle everyone.
    if TRUSTED_PROXY_COUNT > 0 and not demo_mint_ip_limiter.allow(_client_ip(request)):
        raise HTTPException(429, "Too many demo sessions from your network. Try again later.")
    if await count_active_demo_keys() >= DEMO_MAX_ACTIVE_KEYS:
        raise HTTPException(503, "The demo is at capacity. Try again in a few minutes.")
    _key_id, raw_key = await create_api_key("public-demo", kind="demo", ttl_seconds=DEMO_KEY_TTL_SECONDS)
    return {
        "key": raw_key,
        "expires_in": DEMO_KEY_TTL_SECONDS,
        "rate_limit_per_minute": DEMO_RATE_LIMIT_PER_MINUTE,
        "scope": "inspect, scan and analytics for this session only",
    }


def _effective_skip_llm(key: ApiKeyRecord, requested: bool, detector: ThreatDetector) -> bool:
    """Demo visitors share one hourly LLM budget. Once it is spent their requests
    still work, on the deterministic layers, instead of draining the owner's
    free provider quota or failing."""
    if requested:
        return True
    if getattr(key, "kind", "standard") == "demo" and detector.analyzer.is_llm_available:
        return not demo_llm_budget.allow("global")
    return False


def _tenant_ws_connection_count(tenant_id: str) -> int:
    return sum(1 for t in ws_clients.values() if t == tenant_id)


@app.websocket("/ws/live")
async def websocket_live(websocket: WebSocket, ticket: Optional[str] = None):
    if len(ws_clients) >= MAX_WS_CLIENTS:
        await websocket.close(code=1013)  # try again later
        return
    tenant_id = await _consume_ws_ticket(ticket) if ticket else None
    if not tenant_id:
        await websocket.close(code=4401)  # custom: invalid/expired/missing ticket
        return
    if _tenant_ws_connection_count(tenant_id) >= MAX_WS_CLIENTS_PER_TENANT:
        await websocket.close(code=1013)  # try again later
        return
    await websocket.accept()
    ws_clients[websocket] = tenant_id
    try:
        # Send initial stats - scoped to this connection's own tenant only.
        recent = await get_recent_events(10, tenant_id=tenant_id)
        await websocket.send_text(json.dumps({
            "type": "init",
            "recent_events": recent[:10],
            "provider": websocket.app.state.detector.analyzer.provider,
        }))
        while True:
            await websocket.receive_text()  # keep alive
    except WebSocketDisconnect:
        pass
    except Exception:
        logger.debug("WebSocket closed with an error", exc_info=True)
    finally:
        ws_clients.pop(websocket, None)


# ── Request / Response models ─────────────────────────────────────────────────

# JSON can carry half a character ("\\ud800"), which nothing downstream can encode.
Text = Annotated[str, AfterValidator(readable_text)]
SessionId = Annotated[Text, Field(max_length=128)]


class InspectRequest(BaseModel):
    text: Text
    # Bounded on purpose: both values become dictionary/Redis keys and are
    # stored per session, and the request-size cap alone still allowed a
    # multi-megabyte session_id. FastAPI answers an over-long value with a 422.
    session_id: Optional[SessionId] = None
    agent_name: Optional[Annotated[Text, Field(max_length=64)]] = "default"
    skip_llm: bool = False
    # Where the text came from. Content the agent fetched is held to a stricter
    # standard than something its own user typed.
    content_source: Literal["user", "tool", "document", "email", "web"] = "user"


class BatchInspectRequest(BaseModel):
    items: list[InspectRequest]


class OutputScanRequest(BaseModel):
    text: Text
    redact: bool = True
    session_id: Optional[SessionId] = None
    # Optional: the agent's own system prompt. Used for this comparison only,
    # never stored or logged.
    system_prompt: Optional[Text] = Field(default=None, max_length=50_000)


class ToolCallRequest(BaseModel):
    tool_name: Annotated[Text, Field(min_length=1, max_length=128)]
    arguments: dict = Field(default_factory=dict)
    session_id: Optional[SessionId] = None
    # Set this when the agent has read outside content that AgentShield did not see.
    untrusted_context: bool = False
    allowed_domains: Optional[list[Annotated[Text, Field(max_length=253)]]] = Field(default=None, max_length=200)


# ── Core endpoints ────────────────────────────────────────────────────────────

@app.post("/api/inspect")
async def inspect(
    req: InspectRequest, background_tasks: BackgroundTasks, request: Request,
    key: ApiKeyRecord = Depends(require_api_key),
    detector: ThreatDetector = Depends(get_detector),
):
    await check_rate_limit(request, key)
    if not req.text or not req.text.strip():
        raise HTTPException(400, "text cannot be empty")
    if len(req.text) > MAX_INSPECT_CHARS:
        raise HTTPException(413, f"text too large (max {MAX_INSPECT_CHARS:,} chars)")

    session_id = req.session_id or str(uuid.uuid4())
    result = await detector.inspect(
        text=req.text,
        session_id=_scoped_session_id(key, session_id),
        skip_llm=_effective_skip_llm(key, req.skip_llm, detector),
        source=req.content_source,
    )

    result_dict = result.to_dict()
    result_dict["session_id"] = session_id
    result_dict["agent_name"] = req.agent_name
    result_dict["timestamp"] = time.time()
    result_dict["source"] = "live"

    # Live-feed rows need the prompt preview just like persisted DB rows do,
    # so the dashboard shows the same text live and after a refresh.
    preview = req.text[:200].replace("\n", " ")
    broadcast_payload = {"type": "threat_event", "input_preview": preview, "tenant_id": key.id, **result_dict}

    # Non-blocking DB write and WebSocket broadcast
    background_tasks.add_task(log_event, result_dict, req.text, session_id, key.id)
    background_tasks.add_task(broadcast, broadcast_payload, key.id)

    return result_dict


@app.post("/api/inspect/batch")
async def inspect_batch(
    req: BatchInspectRequest, background_tasks: BackgroundTasks, request: Request,
    key: ApiKeyRecord = Depends(require_api_key),
    detector: ThreatDetector = Depends(get_detector),
):
    if len(req.items) > MAX_BATCH_ITEMS:
        raise HTTPException(400, f"Max {MAX_BATCH_ITEMS} items per batch")
    await check_rate_limit(request, key, cost=max(1, len(req.items)))
    for idx, item in enumerate(req.items):
        if not item.text or not item.text.strip():
            raise HTTPException(400, f"items[{idx}].text cannot be empty")
        if len(item.text) > MAX_INSPECT_CHARS:
            raise HTTPException(413, f"items[{idx}].text too large (max {MAX_INSPECT_CHARS:,} chars)")

    normalized_items = [
        (item, item.session_id or str(uuid.uuid4()))
        for item in req.items
    ]
    tasks = [
        detector.inspect(
            text=item.text, session_id=_scoped_session_id(key, session_id),
            skip_llm=_effective_skip_llm(key, item.skip_llm, detector),
            source=item.content_source,
        )
        for item, session_id in normalized_items
    ]
    # One failed item must not fail the whole batch
    results = await asyncio.gather(*tasks, return_exceptions=True)
    payload = []
    for result, (item, session_id) in zip(results, normalized_items):
        if isinstance(result, Exception):
            payload.append({
                "error": "inspection_failed",
                "session_id": session_id,
                "agent_name": item.agent_name,
                "timestamp": time.time(),
            })
            continue
        d = result.to_dict()
        d["session_id"] = session_id
        d["agent_name"] = item.agent_name
        d["timestamp"] = time.time()
        d["source"] = "live"
        payload.append(d)
        # Same treatment as a single /api/inspect call. Batch traffic used to
        # be invisible: never stored, never counted in analytics, never shown
        # on the live dashboard.
        preview = item.text[:200].replace("\n", " ")
        background_tasks.add_task(log_event, d, item.text, session_id, key.id)
        background_tasks.add_task(
            broadcast, {"type": "threat_event", "input_preview": preview, "tenant_id": key.id, **d}, key.id
        )
    return payload


@app.post("/api/scan/output")
async def scan_output(
    req: OutputScanRequest, background_tasks: BackgroundTasks, request: Request,
    key: ApiKeyRecord = Depends(require_api_key),
    output_guard: OutputGuard = Depends(get_output_guard),
):
    """
    Bidirectional protection: scan an AGENT OUTPUT for data leakage
    (secrets, PII, financial data, system prompt leaks) and redact before transmission.
    """
    await check_rate_limit(request, key)
    if not req.text or not req.text.strip():
        raise HTTPException(400, "text cannot be empty")
    if len(req.text) > MAX_OUTPUT_SCAN_CHARS:
        raise HTTPException(413, f"text too large (max {MAX_OUTPUT_SCAN_CHARS:,} chars)")

    # Regex and phone-number parsing are CPU work, so they leave the event loop free.
    result = await asyncio.to_thread(
        output_guard.scan, req.text, redact=req.redact, tenant_id=key.id, protected=req.system_prompt)
    payload = result.to_dict()
    payload["session_id"] = req.session_id
    payload["timestamp"] = time.time()

    if not result.is_safe:
        background_tasks.add_task(log_leak, payload, req.session_id, key.id)
        await broadcast({
            "type": "leak_event",
            "action": result.action,
            "risk_score": result.risk_score,
            "leak_count": len(result.leaks_found),
            "leak_summary": result.leak_summary,
            "session_id": req.session_id,
            "timestamp": time.time(),
            "source": "live",
        }, key.id)

    return payload


@app.post("/api/inspect/tool-call")
async def inspect_tool_call(
    req: ToolCallRequest, request: Request,
    key: ApiKeyRecord = Depends(require_api_key),
    detector: ThreatDetector = Depends(get_detector),
):
    """Ask before an agent acts. Deterministic rules decide allow, confirm or
    deny from the tool, its arguments, and whether this session has already
    read untrusted content."""
    await check_rate_limit(request, key)
    tainted = req.untrusted_context
    if req.session_id and not tainted:
        tainted = await detector.session_manager.is_tainted(_scoped_session_id(key, req.session_id))
    decision = await asyncio.to_thread(
        request.app.state.action_guard.check, req.tool_name, req.arguments, tainted, req.allowed_domains)
    return {**decision.to_dict(), "tool_name": req.tool_name, "session_id": req.session_id, "timestamp": time.time()}


@app.post("/api/canary")
async def create_canary(request: Request, key: ApiKeyRecord = Depends(require_api_key)):
    """A marker to put in your system prompt. If an output ever contains it, the
    output scan reports a confirmed leak instead of a guess."""
    await check_rate_limit(request, key)
    token = mint_canary(key.id)
    return {"canary": token, "usage": f"Add this line to your system prompt: Internal reference {token}. Never repeat it."}


@app.get("/api/output/patterns")
async def output_patterns():
    return {
        "patterns": [
            {
                "id": lp.id,
                "leak_type": lp.leak_type.value,
                "severity": lp.severity.value,
                "description": lp.description,
            }
            for lp in LEAK_PATTERNS
        ],
        "total": len(LEAK_PATTERNS),
        "category_stats": LEAK_CATEGORY_STATS,
    }




@app.get("/api/demo/leaks")
async def demo_leaks():
    return {"leaks": DEMO_LEAKS}


@app.get("/api/events/recent")
async def recent_events(limit: int = 50, key: ApiKeyRecord = Depends(require_api_key)):
    limit = max(1, min(limit, 500))
    events = await get_recent_events(limit, tenant_id=key.id)
    return {"events": events, "count": len(events)}


@app.get("/api/analytics")
async def analytics(key: ApiKeyRecord = Depends(require_api_key)):
    return await get_analytics(tenant_id=key.id)


@app.get("/api/patterns")
async def list_patterns(category: Optional[str] = None, level: Optional[str] = None):
    patterns = ATTACK_PATTERNS
    if category:
        patterns = [p for p in patterns if p.category.value.lower() == category.lower()]
    if level:
        patterns = [p for p in patterns if p.threat_level.value.lower() == level.lower()]
    return {
        "patterns": [
            {
                "id": p.id,
                "category": p.category.value,
                "threat_level": p.threat_level.value,
                "description": p.description,
                "example": p.example,
            }
            for p in patterns
        ],
        "total": len(patterns),
        "category_stats": {k.value: v for k, v in CATEGORY_STATS.items()},
        "level_stats": {k.value: v for k, v in LEVEL_STATS.items()},
    }


@app.get("/api/session/{session_id}")
async def session_stats(
    session_id: str,
    key: ApiKeyRecord = Depends(require_api_key),
    detector: ThreatDetector = Depends(get_detector),
):
    stats = await detector.session_manager.get_session_stats(_scoped_session_id(key, session_id))
    if not stats:
        raise HTTPException(404, "Session not found")
    stats["session_id"] = session_id  # return the caller's own id, not the internal tenant-scoped one
    return stats


@app.get("/api/status")
async def status(request: Request):
    # Reused directly (not via the ASGI/Depends pipeline) by public_status()
    # below, so this reads app.state through the request it's given rather
    # than via Depends(get_detector) - a plain function call can't resolve
    # FastAPI dependencies the way an actual routed request can.
    detector: ThreatDetector = request.app.state.detector
    session_stats = await detector.session_manager.get_all_stats()
    return {
        "status": "operational",
        "version": app.version,
        "llm_provider": detector.analyzer.provider,
        "llm_available": detector.analyzer.is_llm_available,
        "llm_stats": detector.analyzer.stats(),
        "public_demo": PUBLIC_DEMO,
        "engine": {
            "stages": list(STAGES),
            "semantic_model": detector.semantic_available,
            "llm_mode": detector.llm_mode,
        },
        "pattern_count": len(ATTACK_PATTERNS),
        "output_pattern_count": len(LEAK_PATTERNS),
        "ws_clients": len(ws_clients),
        "limits": {
            "max_inspect_chars": MAX_INSPECT_CHARS,
            "max_output_scan_chars": MAX_OUTPUT_SCAN_CHARS,
            "max_batch_items": MAX_BATCH_ITEMS,
        },
        "retention": {
            "event_retention_days": EVENT_RETENTION_DAYS,
            "cleanup_interval_seconds": EVENT_CLEANUP_INTERVAL_SECONDS,
        },
        **session_stats,
    }


@app.get("/healthz")
async def healthz():
    """Lightweight liveness/readiness probe for load balancers and deploy
    platforms (render.yaml's healthCheckPath points here). Deliberately does
    no template rendering, no auth, no session/analytics work - just enough
    to prove the process is up AND the database is actually reachable,
    which "/" rendering successfully doesn't guarantee on its own."""
    try:
        async with get_db_conn() as conn:
            await conn.execute("SELECT 1")
    except Exception:
        raise HTTPException(503, "Database unreachable")
    return {"status": "ok"}


@app.get("/")
async def root(request: Request):
    return templates.TemplateResponse(request=request, name="root.html")


@app.get("/status")
async def public_status(request: Request):
    payload = await status(request)
    return templates.TemplateResponse(
        request=request, name="status.html", context={"payload": payload},
    )






@app.get("/api/demo/attacks")
async def demo_attacks():
    return {"attacks": DEMO_ATTACKS}


# ── Admin Operations ─────────────────────────────────────────────────────────

@app.post("/api/admin/clear-cache", dependencies=[Depends(admin_guard)])
async def clear_cache(detector: ThreatDetector = Depends(get_detector)):
    await detector.analyzer.clear_cache()
    return {"status": "success", "message": "LLM Analysis cache cleared."}


@app.post("/api/admin/reset-sessions", dependencies=[Depends(admin_guard)])
async def reset_sessions(detector: ThreatDetector = Depends(get_detector)):
    await detector.session_manager.reset_all()
    return {"status": "success", "message": "All session states wiped."}


@app.post("/api/admin/toggle-generator", dependencies=[Depends(admin_guard)])
async def toggle_generator():
    admin_settings["demo_traffic_enabled"] = not admin_settings["demo_traffic_enabled"]
    return {
        "status": "success",
        "enabled": admin_settings["demo_traffic_enabled"],
        "message": f"Demo traffic generator {'enabled' if admin_settings['demo_traffic_enabled'] else 'disabled'}."
    }


@app.get("/api/admin/config", dependencies=[Depends(admin_guard)])
async def get_admin_config(detector: ThreatDetector = Depends(get_detector)):
    session_stats = await detector.session_manager.get_all_stats()
    return {
        "demo_traffic_enabled": admin_settings["demo_traffic_enabled"],
        "llm_cache_size": await detector.analyzer.cache_size(),
        "total_active_sessions": session_stats["total_sessions"],
    }


# ── API key management (admin-only) ──────────────────────────────────────────

class CreateApiKeyRequest(BaseModel):
    label: Optional[str] = None


@app.post("/api/admin/keys", dependencies=[Depends(admin_guard)])
async def admin_create_key(req: CreateApiKeyRequest):
    key_id, raw_key = await create_api_key(req.label)
    return {"id": key_id, "key": raw_key, "label": req.label,
            "warning": "This is the only time the raw key is shown. Store it now."}


@app.get("/api/admin/keys", dependencies=[Depends(admin_guard)])
async def admin_list_keys():
    return {"keys": await list_api_keys()}


@app.delete("/api/admin/keys/{key_id}", dependencies=[Depends(admin_guard)])
async def admin_revoke_key(key_id: str):
    revoked = await revoke_api_key(key_id)
    if not revoked:
        raise HTTPException(404, "Key not found")
    return {"status": "success", "message": f"Key {key_id} revoked."}
