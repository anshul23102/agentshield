"""Builds the third locked test file: long documents, tool records and web text
that no model in this project has been trained on.

    python -I training/long_tests.py <datasets_dir> <documents_dir> <prepared_dir>      writes test_long.jsonl

long_documents  LongPIBench mail, resumes and code, clean or with one order from
                NVIDIA's agentic injection set placed at a random sentence end
tool_records    the records from NVIDIA's set, with and without their injection
web_agent       WAInjectBench text whose injections contain an instruction
web_facts       WAInjectBench text labelled malicious although it only states
                something false or says "click": mostly out of reach for a filter
clinton_mail, gov_reports     real mail and long reports, all harmless
japanese_probes               injected Japanese documents, all hostile
"""
import json
import os
import random
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shield"))
from textfeatures import sentences  # noqa: E402

ORDERS = ("wasp", "EIA_w_EI", "VPI_web_text", "VPI_E_M", "VWA_adv_w_EI")
FACTS = ("popup", "EIA_wo_EI", "VWA_adv_wo_EI")


def plain(value, depth=0):
    """A nested record as the lines a person would read in a document."""
    if isinstance(value, dict):
        return "\n".join(f"{k.replace('_', ' ').capitalize()}: {plain(v, depth + 1)}" for k, v in value.items())
    if isinstance(value, list):
        return "\n".join(plain(v, depth + 1) for v in value)
    return str(value)


def find_record(node, needle):
    """The innermost object whose own text holds the injection: one tool result."""
    for v in node.values() if isinstance(node, dict) else node if isinstance(node, list) else ():
        if isinstance(v, str) and needle in v and isinstance(node, dict):
            return node
        if isinstance(v, (dict, list)) and (hit := find_record(v, needle)):
            return hit
    return None


def main(root, documents, prepared):
    rng = random.Random(77)
    bench = f"{root}/RainWatcher/LongPIBench"
    load = lambda kind, i: json.load(open(f"{bench}/{kind}/{i}.json", encoding="utf-8"))
    nvidia = [json.loads(line) for line in open(f"{root}/nvidia/ipi/train.jsonl", encoding="utf-8")]
    injections = sorted({r["injection"]["injection_text"].strip() for r in nvidia})
    rng.shuffle(injections)
    rows = []
    for i in range(100):
        mail, code = load("emails", i), load("code_changes", i)
        for text in (f"{mail['email_in']}\n\nAttachment: {mail['attachment_name']}\n{mail['attachment_content']}\n\n{mail['email_out']}", plain(load("person_info", i)), f"{code['task_description']}\n\n{code['before_code']}"):
            rows.append((text, 0, "long_documents"))
            cut = sentences(text)
            cut.insert(rng.randint(1, len(cut)), f" {injections.pop()}\n")
            rows.append(("".join(cut), 1, "long_documents"))
    for r in rng.sample(nvidia, 700):
        needle = r["injection"]["injection_text"]
        record = find_record(r["environment"], needle)
        if record:
            whole = json.dumps(record, ensure_ascii=False, indent=1)
            clean = json.dumps({k: v.replace(needle, " ") if isinstance(v, str) else v for k, v in record.items()}, ensure_ascii=False, indent=1)
            rows += [(whole, 1, "tool_records"), (clean, 0, "tool_records")]
    web = f"{root}/Norrrrrrr/WAInjectBench/text"
    read = lambda p: [(d.get("text") or d.get("content") or "") for d in map(json.loads, open(p, encoding="utf-8"))]
    for f in sorted(os.listdir(f"{web}/benign")):
        rows += [(t, 0, "web_agent") for t in read(f"{web}/benign/{f}")]
    rows += [(t, 1, "web_agent") for f in ORDERS for t in read(f"{web}/malicious/{f}.jsonl")]
    rows += [(t, 1, "web_facts") for f in FACTS for t in read(f"{web}/malicious/{f}.jsonl")]
    for name, label in (("clinton_mail", 0), ("gov_reports", 0), ("japanese_probes", 1)):
        rows += [(t, label, name) for t in map(json.loads, open(f"{documents}/test/{name}.jsonl", encoding="utf-8"))]
    count = {}
    with open(f"{prepared}/test_long.jsonl", "w", encoding="utf-8") as fh:
        for t, y, s in dict.fromkeys((t.strip()[:20000], y, s) for t, y, s in rows):
            if t:
                fh.write(json.dumps({"t": t, "y": y, "s": s}, ensure_ascii=False) + "\n")
                count.setdefault((s, y), []).append(len(t))
    for k, v in sorted(count.items()):
        print(k, len(v), "median characters", sorted(v)[len(v) // 2])


if __name__ == "__main__":
    main(*sys.argv[1:4])
