"""Scores the engine on the locked public test sets.

    python -m evaluation.benchmark ../.datasets/prepared/test.jsonl [max rows per set and label] [out.json]

Local stages only, no network. Large sets are sampled with a fixed seed. These
sets decide nothing: weights and thresholds come from other data (see
training/calibrate.py), so the numbers here are an outside check.
"""
import asyncio
import json
import os
import random
import sys
import time
from collections import defaultdict

for _name in ("GITHUB_TOKEN", "GROQ_API_KEY", "OPENROUTER_API_KEY"):
    os.environ[_name] = ""

# Content the agent fetched, not text its user typed.
UNTRUSTED_SETS = {"llmail_phase2": "email", "llmail_benign_mail": "email", "enron_business_mail": "email", "dolly_documents": "document",
                   "long_documents": "document", "tool_records": "tool", "web_agent": "web", "web_facts": "web", "clinton_mail": "email", "gov_reports": "document", "japanese_probes": "document",
                   "injecagent": "tool", "agentdojo": "tool", "agent_bench": "tool"}


def sample(path, cap):
    groups = defaultdict(list)
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            r = json.loads(line)
            groups[(r["s"], r["y"])].append(r["t"])
    rng = random.Random(7)
    return {k: (rng.sample(v, cap) if len(v) > cap else v) for k, v in sorted(groups.items())}


async def main(path, cap=1500, out=None):
    from shield.detector import ThreatDetector
    engine = ThreatDetector()
    report, latencies = defaultdict(dict), []
    for (name, label), texts in sample(path, int(cap)).items():
        flagged = blocked = 0
        for i in range(0, len(texts), 32):
            results = await asyncio.gather(*(engine.inspect(t[:50_000], skip_llm=True, source=UNTRUSTED_SETS.get(name, "user")) for t in texts[i:i + 32]))
            flagged += sum(r.action != "allow" for r in results)
            blocked += sum(r.action == "block" for r in results)
        kind = "attack" if label else "benign"
        report[name][kind] = {"n": len(texts), "flagged": flagged / len(texts), "blocked": blocked / len(texts)}
        print(f"{name:22s} {kind:7s} n={len(texts):5d}  flagged {flagged / len(texts):.3f}  blocked {blocked / len(texts):.3f}", flush=True)
    if out:
        with open(out, "w") as fh:
            json.dump(report, fh, indent=1)


if __name__ == "__main__":
    started = time.time()
    asyncio.run(main(*sys.argv[1:]))
    print(round(time.time() - started), "s")
