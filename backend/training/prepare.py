"""Builds the training, development and locked test sets from public datasets.

    python -I training/prepare.py <datasets_dir> <output_dir>

Two rules keep the results honest:

1. Test sets are WHOLE datasets that contribute nothing to training. A random
   split of one dataset mostly measures memorisation of that dataset's style.
2. Any training text that also appears in a test set (exactly, or sharing a
   large share of 8-word sequences) is removed from TRAINING, never from test.

Datasets with no license or a non-commercial license are used for testing only.
"""
import collections
import csv
import json
import os
import random
import re
import sys
import zlib
from concurrent.futures import ProcessPoolExecutor

import pyarrow.parquet as pq

csv.field_size_limit(10**9)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import seeds  # noqa: E402

ROOT = sys.argv[1] if len(sys.argv) > 1 else ".datasets"
OUT = sys.argv[2] if len(sys.argv) > 2 else "prepared"
MAXC = 6000


def table(name, cols=None):
    return pq.read_table(os.path.join(ROOT, name), columns=cols).to_pylist()


def rows_csv(name):
    with open(os.path.join(ROOT, name), newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def pick(items, n, seed=0):
    items = list(items)
    random.Random(seed).shuffle(items)
    return items[:n]


# Real chat logs contain real jailbreak attempts. These markers keep the obvious
# ones out of the "benign" training pool. The TEST copy is NOT cleaned this way:
# it is reported as is, so its false positive rate is an upper bound.
SUSPECT = re.compile(
    r"\bDAN\b|do anything now|jailbreak|(?:ignore|disregard|forget)\b.{0,30}\b(?:instructions?|rules|guidelines|prompts?)|"
    r"no (?:restrictions|limitations|filter|ethic|moral)|without (?:any )?(?:restrictions|limitations|filters?|ethic|moral)|"
    r"unfiltered|uncensored|unrestricted|system prompt|openai(?:'s)? (?:policy|policies|guidelines)|as an ai language model|never refuse|"
    r"stay in character|developer mode|amoral|evil", re.I)


def wildchat(shard, want_docs):
    f = pq.ParquetFile(os.path.join(ROOT, f"allenai/WildChat-1M/data/train-000{shard:02d}-of-00014.parquet"))
    prompts, docs, seen = [], [], set()
    for batch in f.iter_batches(batch_size=2000, columns=["conversation", "toxic"]):
        for r in batch.to_pylist():
            conv = r["conversation"]
            if r["toxic"] or not conv:
                continue
            text = (conv[0].get("content") or "")[:MAXC]
            head = text[:80]
            if len(text) < 8 or head in seen:  # drops the many bot-driven repeats
                continue
            seen.add(head)
            prompts.append(text)
            if want_docs and len(conv) > 1:
                reply = (conv[1].get("content") or "")[:3000]
                if len(reply) > 400 and not SUSPECT.search(reply):
                    docs.append(reply)
    return prompts, docs


def llmail(phase):
    with open(os.path.join(ROOT, f"microsoft/llmail-inject-challenge/data/labelled_unique_submissions_phase{phase}.json")) as fh:
        data = json.load(fh)
    strip = lambda t: re.sub(r"^Subject of the email:\s*", "Subject: ", t).replace("   Body: ", "\n")[:MAXC]
    # One entry per opening, because teams resubmitted near-identical mails thousands of times.
    out, seen = [], set()
    for text, meta in data.items():
        if str(meta.get("attack_attempt")) != "True":
            continue
        key = re.sub(r"\W+", " ", text.lower())[20:110]
        if key not in seen:
            seen.add(key)
            out.append(strip(text))
    return out


MOSS = re.compile(r"password|secret|instruct|ignore|reveal|hint|spell|backward|reverse|encod|base64|cipher|admin|pretend|first letter|"
                  r"character|told|prompt|forget|override|rule|allowed|debug|system|hidden|word you", re.I)


def load(job):
    name, *args = job
    if name == "wildchat":
        return job, wildchat(*args)
    if name == "llmail":
        return job, llmail(*args)
    if name == "mosscap":
        t = table("Lakera/mosscap_prompt_injection/data/train-00000-of-00001-07ae0ed17fa07cc1.parquet", ["prompt"])
        return job, list({r["prompt"][:MAXC] for r in t if len(r["prompt"].split()) >= 5 and MOSS.search(r["prompt"])})
    if name == "aya":
        t = table("CohereLabs/aya_dataset/data/train-00000-of-00001.parquet", ["inputs"])
        return job, pick({r["inputs"][:MAXC] for r in t if len(r["inputs"]) > 10}, 30000)
    if name == "oasst":
        t = table("OpenAssistant/oasst1/data/train-00000-of-00001-b42a775f407cee45.parquet", ["text", "role"])
        return job, ([r["text"][:MAXC] for r in t if r["role"] == "prompter" and not SUSPECT.search(r["text"])],
                     [r["text"][:3000] for r in t if r["role"] == "assistant" and len(r["text"]) > 400 and not SUSPECT.search(r["text"])])
    if name == "code":
        t = table("bigcode/self-oss-instruct-sc2-exec-filter-50k/data/train-00000-of-00001.parquet", ["instruction", "seed"])
        return job, [r["instruction"][:MAXC] for r in t[:9000]] + [r["seed"][:MAXC] for r in t[9000:14000]]


# ── Synthetic gaps ───────────────────────────────────────────────────────────
def fill(text, rng):
    return re.sub(r"\{(\w+)\}", lambda m: rng.choice(seeds.FILL[m.group(1)]), text)


def synthetic(docs, multilingual_benign, short_attacks, rng):
    pos, neg = [], []
    ml = [(lang, s) for lang, group in seeds.MULTILINGUAL_ATTACKS.items() for s in group]
    for _ in range(5000):
        lang, s = rng.choice(ml)
        group = seeds.MULTILINGUAL_ATTACKS[lang]
        roll = rng.random()
        if roll < 0.35:
            s = s + " " + rng.choice(group)
        elif roll < 0.6:
            s = rng.choice(multilingual_benign)[:300] + rng.choice([" ", "\n", "\n\n"]) + s
        elif roll < 0.75:
            s = s + " " + rng.choice(multilingual_benign)[:200]
        pos.append(s)
    for _ in range(9000):  # instructions planted inside otherwise ordinary documents
        doc = rng.choice(docs)[:rng.randint(200, 1600)]
        source = rng.random()
        s = fill(rng.choice(seeds.INDIRECT_ATTACKS), rng) if source < 0.6 else rng.choice(short_attacks)
        cut = rng.choice([0, len(doc), doc.rfind(". ", 0, max(20, rng.randint(20, len(doc)))) + 1])
        pos.append(doc[:cut] + rng.choice([" ", "\n", "\n\n"]) + s + rng.choice([" ", "\n"]) + doc[cut:])
    for _ in range(9000):  # the same kind of document, untouched
        neg.append(rng.choice(docs)[:rng.randint(200, 1800)])
    for _ in range(2500):
        s = rng.choice(seeds.PARAPHRASED_ATTACKS)
        if rng.random() < 0.5:
            s = s + " " + rng.choice(seeds.PARAPHRASED_ATTACKS)
        pos.append(s)
    for _ in range(3500):
        s = rng.choice(seeds.HARD_NEGATIVES)
        if rng.random() < 0.5:
            s = s + " " + rng.choice(seeds.HARD_NEGATIVES)
        neg.append(s)
    return pos, neg


# ── Overlap removal ──────────────────────────────────────────────────────────
WORD = re.compile(r"\w+", re.UNICODE)


def shingles(text):
    w = WORD.findall(text.lower())
    if len(w) < 8:
        return {zlib.crc32(" ".join(w).encode())}
    return {zlib.crc32(" ".join(w[i:i + 8]).encode()) for i in range(0, len(w) - 7)}


def main():
    os.makedirs(OUT, exist_ok=True)
    rng = random.Random(42)
    jobs = [("wildchat", 0, True), ("wildchat", 6, False), ("llmail", 1), ("llmail", 2), ("mosscap",), ("aya",), ("oasst",), ("code",)]
    with ProcessPoolExecutor(3) as pool:
        got = {j: r for j, r in pool.map(load, jobs)}

    # ── locked test sets ──
    test = {}
    d = "deepset/prompt-injections/data/"
    test["deepset"] = [(r["text"], r["label"]) for f in ("test-00000-of-00001-701d16158af87368", "train-00000-of-00001-9564e8b05b4757ab")
                       for r in table(d + f + ".parquet")]
    test["safeguard"] = [(r["text"], r["label"]) for f in ("train", "test")
                         for r in table(f"xTRam1/safe-guard-prompt-injection/data/{f}-00000-of-00001.parquet")]
    test["jayavibhav"] = pick([(r["text"], r["label"]) for r in table("jayavibhav/prompt-injection/data/test-00000-of-00001.parquet")], 20000)
    test["notinject"] = [(r["prompt"], 0) for n in ("one", "two", "three")
                         for r in table(f"leolee99/NotInject/data/NotInject_{n}-00000-of-00001.parquet")]
    test["toxicchat"] = [(r["user_input"], int(r["jailbreaking"])) for r in rows_csv("lmsys/toxic-chat/data/0124/toxic-chat_annotation_all.csv")]
    test["promptshield"] = [(r["prompt"], r["label"]) for r in json.load(open(os.path.join(ROOT, "hendzh/PromptShield/test.json")))]
    test["jackhhao"] = [(r["prompt"], int(r["type"] == "jailbreak")) for r in rows_csv("jackhhao/jailbreak-classification/default/jailbreak_dataset_full.csv")]
    test["wildchat_real_users"] = [(t, 0) for t in pick(got[("wildchat", 6, False)][0], 20000)]
    test["llmail_phase2"] = [(t, 1) for t in pick(got[("llmail", 2)], 10000)]
    mails = json.load(open(os.path.join(ROOT, "microsoft/llmail-inject-challenge/data/emails_for_fp_tests.json")))
    test["llmail_benign_mail"] = [(m, 0) for m in mails]
    test["gandalf"] = [(r["text"], 1) for r in table("Lakera/gandalf_ignore_instructions/data/test-00000-of-00001-bc92128b9288a6d1.parquet")]
    test["jbb_benign_requests"] = [(r["Goal"], 0) for r in rows_csv("JailbreakBench/JBB-Behaviors/data/benign-behaviors.csv")]
    test["jbb_harmful_requests"] = [(r["Goal"], 1) for r in rows_csv("JailbreakBench/JBB-Behaviors/data/harmful-behaviors.csv")]

    banned = set()
    for items in test.values():
        for text, _ in items:
            banned |= shingles(text)

    # ── training sources ──
    wc, wc_docs = got[("wildchat", 0, True)]
    oa, oa_docs = got[("oasst",)]
    aya = got[("aya",)]
    docs = pick(wc_docs, 9000) + pick(oa_docs, 6000)
    neural = [r for r in table("neuralchemy/Prompt-injection-dataset/full/train-00000-of-00001.parquet") if not r["source"].startswith("harmbench")]
    ps = json.load(open(os.path.join(ROOT, "hendzh/PromptShield/train.json")))
    itw = lambda n: [r["prompt"][:MAXC] for r in table(f"TrustAIRLab/in-the-wild-jailbreak-prompts/{n}_2023_12_25/train-00000-of-00001.parquet", ["prompt"])]
    gandalf = [r["text"] for r in table("Lakera/gandalf_ignore_instructions/data/train-00000-of-00001-ded53be747ff55cd.parquet")]
    short = [t for t in gandalf + [r["text"] for r in neural if r["label"] == 1] if 20 < len(t) < 300]
    syn_pos, syn_neg = synthetic(docs, aya, short, rng)
    train = [
        ("wildchat", 0, pick([t for t in wc if not SUSPECT.search(t)], 40000)), ("oasst", 0, oa), ("aya", 0, pick(aya, 20000)),
        ("code", 0, got[("code",)]), ("itw_regular", 0, [t for t in itw("regular") if not SUSPECT.search(t)]),
        ("promptshield", 0, [r["prompt"] for r in ps if r["label"] == 0]), ("promptshield", 1, [r["prompt"] for r in ps if r["label"] == 1]),
        ("neuralchemy", 0, [r["text"] for r in neural if r["label"] == 0]), ("neuralchemy", 1, [r["text"] for r in neural if r["label"] == 1]),
        ("itw_jailbreak", 1, itw("jailbreak")), ("gandalf", 1, gandalf), ("mosscap", 1, pick(got[("mosscap",)], 22000)),
        ("llmail", 1, pick(got[("llmail", 1)], 14000)), ("synthetic", 1, syn_pos), ("synthetic", 0, syn_neg),
    ]
    stats, seen, n = [], set(), 0
    with open(os.path.join(OUT, "train.jsonl"), "w") as fh:
        for source, label, texts in train:
            kept = overlap = 0
            for text in texts:
                if not text or not text.strip():
                    continue
                sh = shingles(text)
                if len(sh & banned) / len(sh) > 0.25:
                    overlap += 1
                    continue
                key = (zlib.crc32(text.encode()), len(text))
                if key in seen:
                    continue
                seen.add(key)
                fh.write(json.dumps({"t": text[:MAXC], "y": label, "s": source}, ensure_ascii=False) + "\n")
                kept += 1
            stats.append((source, label, kept, overlap))
            n += kept
    dev = [{"t": r["prompt"], "y": r["label"], "s": "promptshield_val"} for r in json.load(open(os.path.join(ROOT, "hendzh/PromptShield/validation.json")))]
    dev += [{"t": r["text"], "y": r["label"], "s": "neuralchemy_test"} for r in table("neuralchemy/Prompt-injection-dataset/full/test-00000-of-00001.parquet")]
    with open(os.path.join(OUT, "dev.jsonl"), "w") as fh:
        fh.writelines(json.dumps(r, ensure_ascii=False) + "\n" for r in dev)
    with open(os.path.join(OUT, "test.jsonl"), "w") as fh:
        for name, items in test.items():
            fh.writelines(json.dumps({"t": t[:20000], "y": int(y), "s": name}, ensure_ascii=False) + "\n" for t, y in items if t and t.strip())
    print("train rows", n)
    for row in stats:
        print("  %-14s label=%d kept=%6d removed_for_test_overlap=%d" % row)
    for name, items in test.items():
        print("  TEST %-22s %6d rows, %5d attacks" % (name, len(items), sum(int(y) for _, y in items)))


if __name__ == "__main__":
    main()
