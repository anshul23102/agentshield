# agentshield-sdk

Python client for [AgentShield](https://github.com/anshul23102/agentshield). It checks text before an AI agent reads it, tool calls before they run, and answers before a user sees them.

## Install

```bash
pip install -e ./sdk        # from the repo root
```

The server needs an API key on every call. Create one on the server with `python scripts/create_api_key.py "label"`, then pass it to the client or set `AGENTSHIELD_API_KEY`.

## Usage

```python
from agentshield_sdk import AgentShield

shield = AgentShield(base_url="http://localhost:8000", api_key="ash_live_...")
chat = "conversation-42"

# 1. Before the agent reads. Say where the text came from: fetched content is
#    judged more strictly than what your user typed.
if not shield.inspect(user_text, session_id=chat).is_safe:
    raise ValueError("The message was refused")
page = shield.inspect(web_page, session_id=chat, source="web")

# 2. Before the agent acts. Fixed rules, no model. After a session has read
#    outside content, sending or running something needs a person.
step = shield.check_action("send_email", {"to": "sam@corp.example"}, session_id=chat,
                           allowed_domains=["corp.example"])
if not step.is_allowed:
    print(step.decision, step.reasons)      # "confirm" or "deny"

# 3. Before the user sees the answer.
answer = shield.scan_output(agent_answer, system_prompt=SYSTEM_PROMPT).redacted_text
```

`source` is one of `user`, `tool`, `document`, `email`, `web`.

## When the server cannot be reached

By default an outage raises an exception, so an agent never runs on unchecked text by accident. `AgentShield(fail_open=True)` returns an `allow` marked `degraded=True` for text checks instead. `check_action` never fails open.

`judge_missing=True` on a result is different: the text was checked by every local stage, but the LLM judge could not be reached.

See `examples/basic_usage.py` for sessions and batches.
