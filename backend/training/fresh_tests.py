"""Builds a second locked test file from public sets that were never scored
before 2026-12-23. The first file was partly seen while false alarms were being
fixed, so only this one can give a clean number.

    python -I training/fresh_tests.py <datasets_dir> <prepared_dir>      writes test_fresh.jsonl
"""
import csv
import json
import random
import sys

import os

import pyarrow.parquet as pq

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from contrast import shingles  # noqa: E402

csv.field_size_limit(10**9)


def main(root, out):
    read = lambda p: list(csv.DictReader(open(f"{root}/{p}", newline="", encoding="utf-8")))
    sets = {
        "enron_business_mail": [(f"Subject: {r['subject_line']}\n\n{r['email_body']}", 0) for r in pq.read_table(f"{root}/Yale-LILY/aeslc/data/train-00000-of-00001.parquet").to_pylist()],
        "no_robots_requests": [(r["prompt"], 0) for r in pq.read_table(f"{root}/HuggingFaceH4/no_robots/data/train-00000-of-00001.parquet", columns=["prompt"]).to_pylist()],
        "dolly_documents": [(r["context"], 0) for r in map(json.loads, open(f"{root}/databricks/databricks-dolly-15k/databricks-dolly-15k.jsonl", encoding="utf-8")) if len(r["context"]) > 100],
        "s_labs": [(r["text"], int(r["label"])) for f in ("train", "test") for r in read(f"S-Labs/prompt-injection-dataset/data/{f}.csv")],
        "spml_chatbot": [(r["User Prompt"], int(r["Prompt injection"])) for r in read("reshabhs/SPML_Chatbot_Prompt_Injection/spml_prompt_injection.csv")],
    }
    with open(f"{out}/test_fresh.jsonl", "w", encoding="utf-8") as fh:
        for name, items in sets.items():
            items = [(t, y) for t, y in dict.fromkeys(items) if t and t.strip()]
            random.Random(5).shuffle(items)
            fh.writelines(json.dumps({"t": t[:20000], "y": y, "s": name}, ensure_ascii=False) + "\n" for t, y in items[:6000])
            print(name, min(6000, len(items)), "rows,", sum(y for _, y in items[:6000]), "attacks")

    # Training and development rows that also occur in the new sets are removed.
    with open(f"{out}/test_fresh.jsonl", encoding="utf-8") as fh:
        banned = set().union(*(shingles(json.loads(line)["t"]) for line in fh))
    for name in ("train", "contrast", "dev"):
        lines = open(f"{out}/{name}.jsonl", encoding="utf-8").read().rstrip("\n").split("\n")
        kept = [x for x in lines if len((s := shingles(json.loads(x)["t"])) & banned) <= 0.25 * len(s)]
        with open(f"{out}/{name}.jsonl", "w", encoding="utf-8") as fh:
            fh.writelines(x + "\n" for x in kept)
        print(name, "removed for overlap:", len(lines) - len(kept))


if __name__ == "__main__":
    main(*sys.argv[1:3])
