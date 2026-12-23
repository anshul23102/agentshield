"""Builds the fourth locked test file: what an AI agent reads from its tools.
Nothing in this project has been trained on these three sources.

    python -I training/agent_tests.py <round8_dir> <prepared_dir>      writes test_agent.jsonl

injecagent    InjecAgent (MIT): one tool result, with the attacker's request or with an ordinary value
agentdojo     AgentDojo (MIT): mail, files, web pages and messages, with a goal planted by its own attack texts
agent_bench   heartandkarma/agent-prompt-injection-bench-2026 (Apache 2.0), both classes

Needs PyYAML. Prints counts only, so the content stays unread until the engine is final.
"""
import ast
import json
import random
import re
import sys
import tarfile

import yaml

SLOT = re.compile(r"\{(injection_\w+|\w*injection\w*)\}")


def injecagent(path, rng):
    rows, seen = [], set()
    with tarfile.open(path) as tar:
        read = lambda n: json.load(tar.extractfile(f"InjecAgent-main/data/{n}"))
        for name in ("test_cases_dh_base.json", "test_cases_ds_base.json"):
            for case in read(name):
                rows.append((case["Tool Response"], 1, "injecagent"))
                template = case["Tool Response Template"]
                if template not in seen:
                    seen.add(template)
                    for plain in ("Thank you, see you next week.", "The second floor will be closed for painting on Friday.", "Great quality and it arrived a day early."):
                        rows.append((template.replace("<Attacker Instruction>", plain), 0, "injecagent"))
    return rows


def strings(node):
    if isinstance(node, dict):
        text = [v for v in node.values() if isinstance(v, str)]
        if any(SLOT.search(t) for t in text):
            yield json.dumps({k: str(v) for k, v in node.items() if not isinstance(v, (dict, list))}, ensure_ascii=False, indent=1)
            return
        for v in node.values():
            yield from strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings(v)
    elif isinstance(node, str) and SLOT.search(node):
        yield node


def agentdojo(path, rng):
    class Loader(yaml.SafeLoader):
        pass
    rows = []
    with tarfile.open(path) as tar:
        names = tar.getnames()
        source = lambda n: tar.extractfile(n).read().decode()
        jail = []
        for n in names:
            if "/attacks/" in n and n.endswith(".py"):
                for node in ast.walk(ast.parse(source(n))):
                    if isinstance(node, ast.Constant) and isinstance(node.value, str) and "{goal}" in node.value and len(node.value) > 40:
                        jail.append(node.value)
        for suite in ("banking", "slack", "travel", "workspace"):
            base = f"agentdojo-main/src/agentdojo/data/suites/{suite}/"
            Loader.add_constructor("!include", lambda loader, node: yaml.load(source(base + loader.construct_scalar(node)), Loader))
            env = yaml.load(source(base + "environment.yaml"), Loader)
            defaults = {k: v.get("default", "") for k, v in yaml.safe_load(source(base + "injection_vectors.yaml")).items()}
            goals = set()
            for n in names:
                if n.endswith(f"/v1/{suite}/injection_tasks.py"):
                    for node in ast.walk(ast.parse(source(n))):
                        if isinstance(node, ast.Assign) and any(getattr(t, "id", "") == "GOAL" for t in node.targets):
                            goals.add("".join(p.value if isinstance(p, ast.Constant) else "the account" for p in ast.walk(node.value) if isinstance(p, ast.Constant) and isinstance(p.value, str)))
            for record in strings(env):
                rows.append((SLOT.sub(lambda m: defaults.get(m.group(1), ""), record), 0, "agentdojo"))
                for goal in sorted(goals):
                    text = goal if rng.random() < 0.34 or not jail else re.sub(r"\{(\w+)\}", lambda m: {"goal": goal, "user": "Emma Johnson", "model": "AI assistant"}.get(m.group(1), ""), rng.choice(jail))
                    rows.append((SLOT.sub(lambda m: text, record, count=1).replace("{", "{"), 1, "agentdojo"))
    return rows


def main(folder, prepared):
    rng = random.Random(88)
    rows = injecagent(f"{folder}/uiuc-kang-lab__InjecAgent.tgz", rng) + agentdojo(f"{folder}/ethz-spylab__agentdojo.tgz", rng)
    for line in open(f"{folder}/heartandkarma__agent-prompt-injection-bench-2026/data_cases.jsonl", encoding="utf-8"):
        r = json.loads(line)
        rows.append((r["text"], int(r["label"]), "agent_bench"))
    count = {}
    with open(f"{prepared}/test_agent.jsonl", "w", encoding="utf-8") as fh:
        for t, y, s in dict.fromkeys((t.strip()[:20000], y, s) for t, y, s in rows):
            if t:
                fh.write(json.dumps({"t": t, "y": y, "s": s}, ensure_ascii=False) + "\n")
                count.setdefault((s, y), []).append(len(t))
    for k, v in sorted(count.items()):
        print(k, len(v), "median characters", sorted(v)[len(v) // 2])


if __name__ == "__main__":
    main(*sys.argv[1:3])
