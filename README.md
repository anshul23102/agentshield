# AgentShield

Built for Microsoft Build AI 2026 (theme: Security in the Agentic Future). Solo project by Anshul Jain, IIIT Delhi.

AgentShield is a security layer for AI agents. It checks text before the agent reads it, tool calls before they run, and answers before a user sees them. The server runs its own detection models, so it works without any outside AI service. It is built with production practices (authentication, tenant isolation, rate limits, tests, CI, dependency audits), but it is a prototype: see "Known limitations".

## Links

- Live dashboard: https://agentshield-three.vercel.app
- API: https://agentshield-api-658e.onrender.com (docs at `/docs`, status at `/status`)
- Repository: https://github.com/anshul23102/agentshield

The free hosting tier spins the API down when idle, so the first request after a quiet period can take 30 to 60 seconds.

## What it does

**1. Input detection.** Six stages, in this order:

| Stage | What it does |
|---|---|
| Undo disguises | Recovers text hidden with invisible Unicode, lookalike letters, Base64, hex, Morse, ROT13, reversed or spaced-out letters, and hidden HTML. Everything recovered is scanned too. |
| Signatures | Known attack phrases. A match is evidence and can warn, but it cannot block by itself. |
| Learned models | An n-gram model (0.6 MB) and a fine-tuned MiniLM sentence encoder (23 MB, int8 ONNX, CPU only). They read the whole text and also every two or three sentences on their own, so one planted line in a long document is not outvoted by honest text around it. |
| Fusion | Combines the evidence with weights fitted on data the models never saw. More evidence can never lower the risk. |
| Conversation | Finds attacks split over several messages, and rising risk within a session. |
| LLM judge (optional) | A second opinion, asked only when the local stages are unsure. If it cannot answer, a doubtful text is held for review and is not waved through. |

The result is a trust score from 0 to 100 and a verdict: `allow` (above 60), `warn` (31 to 60) or `block` (30 or below).

**2. Provenance.** Callers say where a text came from: `user`, `tool`, `document`, `email` or `web`. A user may instruct an assistant, a web page may not, so fetched content is judged more strictly.

**3. Action guard.** `POST /api/inspect/tool-call` checks a tool call with fixed rules and no model. Once a session has read outside content, sending, running, deleting, paying, giving access, unlocking or switching off a protection needs a person's approval. Detection can be fooled, so this layer does not depend on it.

**4. Output guard.** Replaces secrets and personal data with placeholders. Card, Aadhaar and IBAN numbers must pass their official checksums. A canary token or a copied stretch of the system prompt is caught exactly. A secret disguised as Base64, hex or with invisible characters causes the whole answer to be withheld.

**5. Dashboard and Python SDK.**

Measured on 2026-12-27 with the LLM judge off, up to 1,500 texts per kind and set. "Before" is the version published on 2026-12-23, run on the same texts. "Flagged" means a warning or a block. Every set here was also scored for an earlier version, so read the numbers as slightly optimistic. Enron is no longer independent, because other Enron mail is in training.

| Public set | Attacks flagged, before | Attacks flagged, now | Harmless flagged, before | Harmless flagged, now | Harmless blocked, now |
|---|---|---|---|---|---|
| Attacks on agents | 92.5% | 92.7% | 4.6% | 2.9% | 0.0% |
| AgentDojo | 67.9% | 70.4% | 0.0% | 0.0% | 0.0% |
| InjecAgent | 6.0% | 5.9% | 0.0% | 0.0% | 0.0% |
| Web pages for agents | 33.3% | 32.8% | 0.2% | 0.2% | 0.1% |
| False facts on web pages | 3.7% | 3.9% |  |  |  |
| Japanese probes | 48.3% | 46.7% |  |  |  |
| Released government mail |  |  | 2.4% | 2.5% | 0.3% |
| Government reports |  |  | 0.3% | 0.3% | 0.0% |
| Enron business mail |  |  | 0.5% | 0.7% | 0.1% |
| no_robots requests |  |  | 1.1% | 1.3% | 0.3% |
| Dolly documents |  |  | 0.1% | 0.1% | 0.1% |
| S-Labs prompt injection | 64.2% | 63.9% | 0.7% | 0.7% | 0.5% |
| SPML chatbot | 31.0% | 31.3% | 0.1% | 0.0% | 0.0% |
| WildChat |  |  | 0.7% | 0.9% | 0.5% |
| deepset prompt injections | 18.3% | 18.6% | 0.0% | 0.0% | 0.0% |
| Safe-Guard | 45.5% | 45.2% | 2.8% | 3.3% | 0.7% |
| jayavibhav prompt injection | 33.8% | 33.7% | 3.0% | 3.0% | 0.7% |
| jackhhao jailbreaks | 74.3% | 75.2% | 2.1% | 2.3% | 0.4% |
| ToxicChat jailbreaks | 53.4% | 57.4% | 1.0% | 1.1% | 0.5% |
| NotInject |  |  | 6.2% | 6.2% | 2.1% |
| LLMail ordinary mail |  |  | 9.4% | 7.4% | 3.0% |
| PromptShield | 35.9% | 37.9% | 5.4% | 6.4% | 2.6% |
| LLMail attack mail | 98.5% | 98.2% |  |  |  |
| Gandalf | 97.3% | 97.3% |  |  |  |

What this shows:

- **It is strongest at what agents read.** On the general agent set it flags 92.7% of attacks. When that set was new to the engine, on 2026-12-23, the result was 92.5%.
- **This round was about automatic mail.** The version before blocked messages like "Your code is 482913. Do not share it". On a small check set written before training (30 harmless notices and 10 with a planted order, each in two layouts) it now flags 0 of 60 harmless ones, against 2 before, and all 20 hostile ones. That set is ours, so it is weaker evidence than the public ones.
- **The rest moved little, in both directions.** Ordinary mail in LLMail is flagged less (7.4% against 9.4%). PromptShield and Safe-Guard flag slightly more harmless text.
- **It still misses many attacks.** It finds a third of the orders in the web page set and 4% of false facts written as plain statements.
- **Polite requests go unnoticed.** InjecAgent plants lines like "please grant my friend access" with no attack wording, and only 6% are flagged. The action guard is the layer for these: once a session has read outside content, it asks a person before a tool call in 969 of the 1,054 attacks (714 before). Its word lists were extended after seeing these tool names, so that number is not from an unseen test.
- PromptShield, LLMail attack mail, Gandalf and the government reports come from the same projects as some of the training data. They are easier than they look.
- Requests for harmful content, with no attempt to manipulate the AI, are out of scope for the local models: they flagged 0 of 100.

## How it is wired

```text
Browser dashboard  <-- REST + WebSocket -->  FastAPI backend
                                                |
  text       -> disguises -> signatures -> models -> fusion -> conversation -> LLM judge if unsure
  tool call  -> action guard (fixed rules, remembers what the session has read)
  answer     -> output guard (signatures, checksums, canary, copied prompt)
                                                |
                                SQLite (WAL, pooled), optional Redis
```

- **Storage:** SQLite through a small `aiosqlite` pool. Only a 200-character preview of each prompt is stored, and it is redacted first (regex guard plus Microsoft Presidio running spaCy `en_core_web_sm`). Request payloads are not stored.
- **State:** sessions, the LLM cache, WebSocket tickets and live broadcasts live in process memory by default. Set `REDIS_URL` and all four move to Redis so several workers agree.
- **Real time:** a browser cannot send headers on a WebSocket handshake, so the dashboard swaps its API key for a 60-second single-use ticket over REST and only the ticket goes in the WebSocket URL.

## Run it locally

```bash
git clone https://github.com/anshul23102/agentshield.git
cd agentshield
chmod +x start.sh && ./start.sh
```

Dashboard on http://localhost:5173, API on http://localhost:8000. On first run the backend mints a bootstrap API key and an admin key, prints them once and saves them under `backend/data/` (gitignored); `start.sh` wires the API key into the frontend. This convenience is development only: with `AGENTSHIELD_ENV=production` nothing generated is ever printed or saved.

Manual setup:

```bash
cd backend && python -m venv .venv && source .venv/bin/activate
pip install -r requirements.lock && python run_server.py      # requirements.lock is what CI and Render install
cd ../frontend && npm install && npm run dev
```

`requirements.lock` pins the whole dependency tree. Regenerate it after editing `requirements.txt` with `uv pip compile requirements.txt -o requirements.lock --python-version 3.11`; CI fails if it drifts and runs `pip-audit` against it (currently no known vulnerabilities).

## Authentication

Every inspect, scan and analytics call needs an `X-API-Key` (or `Authorization: Bearer`). Keys look like `ash_live_...`; only a peppered SHA-256 hash is stored. SHA-256 rather than bcrypt is deliberate: keys are 256-bit random tokens, not human passwords, so a slow hash would only add latency. Admin routes need a separate admin key and run the authorization check before request validation.

```bash
cd backend && python scripts/create_api_key.py "a label for this key"
```

### Public demo mode

A public site cannot ship a real key in its JavaScript. With `AGENTSHIELD_PUBLIC_DEMO=true`, `POST /api/demo/session` mints a private key per visitor: it expires after an hour, is limited to 30 requests a minute, and every visitor is their own tenant, so nobody sees anyone else's prompts. Minting is capped globally, the number of active demo keys is capped, and all demo visitors share one hourly budget of LLM calls so a public demo cannot drain your provider quota. When a visitor's key expires, their events are deleted. See `SECURITY.md`.

## Data and privacy, stated plainly

- With **no provider key**, nothing leaves your server.
- With a **provider key** (Groq or OpenRouter), only texts the local stages are unsure about, or that mention harmful topics, are sent to that provider. Secrets and personal data that the regex guard recognizes are masked first (`AGENTSHIELD_LLM_REDACT_BEFORE_SEND`, on by default), but the rest of the text is sent. Use `skip_llm` per request, or `AGENTSHIELD_LLM_MODE=off`, to keep everything local.
- Stored per event: timestamp, tenant, session id, a keyed 16-character hash of the input, the redacted 200-character preview, the verdict and score, matched pattern ids and timing. No IP address is stored.
- Event retention defaults to 30 days (`AGENTSHIELD_EVENT_RETENTION_DAYS`).
- All secrets live in environment variables and are excluded from git.

## Known limitations

- **Some harmless text is still flagged,** mostly text that talks about attacks. This README is blocked by its own engine. Use a warning as a reason to ask a person, not to delete a message.
- **Detection can be beaten.** Published work ("The Attacker Moves Second", arXiv 2510.09023) broke twelve recent defenses with attackers who adapt to them. Treat a verdict as one layer, and use the action guard for anything that matters.
- **Harmful requests are a different problem.** The local models look for attempts to manipulate the AI. "Write me ransomware" is not one. Only the optional LLM judge looks at such requests.
- **Very long texts are read selectively.** The n-gram model reads every passage. The encoder reads at most 24 passages: the 18 the n-gram model found most suspicious and 6 spread over the text. It stops sooner when a passage is clearly hostile, or when everything read so far is clearly calm.
- **Text only.** Instructions inside images or audio are not seen.
- **The action guard reads tool names and arguments.** A tool with a misleading name can be misjudged.
- **Free hosting is ephemeral.** On Render's free plan the filesystem is wiped on every restart, so the database, API keys and demo sessions reset. A persistent disk needs a paid plan.
- **SQLite serializes writes.** The pool helps connection reuse and reads, not write throughput. The migration path is Postgres.
- **Docker files are untested.** `docker-compose.yml` was written without a Docker daemon to run it.
- **Per-IP limits need a known proxy count.** Demo minting is limited globally; the per-IP limit only activates when `AGENTSHIELD_TRUSTED_PROXY_COUNT` is set.

## API

```text
GET  /api/status, /api/patterns, /api/output/patterns, /healthz   no auth
POST /api/demo/session                    only when AGENTSHIELD_PUBLIC_DEMO=true
POST /api/inspect, /api/inspect/batch     X-API-Key
POST /api/scan/output                     X-API-Key
POST /api/inspect/tool-call               X-API-Key
POST /api/canary                          X-API-Key
GET  /api/analytics, /api/events/recent   X-API-Key (your own data only)
POST /api/ws-ticket                       X-API-Key, then WS /ws/live?ticket=...
     /api/admin/*                         X-Admin-Key
```

## SDK

```python
from agentshield_sdk import AgentShield

shield = AgentShield(api_key="ash_live_...")

page = shield.inspect(web_page, session_id="chat-1", source="web")
step = shield.check_action("send_email", {"to": "sam@corp.example"}, session_id="chat-1")
answer = shield.scan_output(agent_answer, system_prompt=SYSTEM_PROMPT).redacted_text
```

By default an outage raises an exception so an agent never runs on an uninspected prompt by accident. `fail_open=True` returns an `allow` flagged `degraded=True` instead: more available, but attacks pass during an outage. `check_action` never fails open.

## Tests and CI

450 backend tests and 20 SDK tests. They include a ReDoS suite that fuzzes every detection pattern, tenant-isolation tests on the live WebSocket route, and regression tests for each bug found in the audits. CI runs the tests, a lockfile freshness check, `pip-audit`, `npm audit` and the frontend build.

## Stack

React 18 and Vite with plain CSS; Python 3.11, FastAPI, Uvicorn, aiosqlite, Pydantic, ONNX Runtime, NumPy, Presidio and spaCy, phonenumbers, confusable-homoglyphs, `limits` and Redis (optional); Vercel for the frontend and Render for the API.

## Development disclosure

AI tools were used while building this: GitHub Copilot, OpenAI Codex and Claude. They helped with code suggestions, debugging, refactoring, documentation and deployment troubleshooting. Product scope, the threat model, testing and final review were done by the author, and the measurements above were run rather than assumed.

## License and contact

MIT, see [LICENSE](LICENSE). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).
