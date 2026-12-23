"""Training passages shaped like what an agent's tools return: HTML, listings,
reviews, page trees, JSON records and tool descriptions, clean or with an order.

    python -I training/agent_data.py <prepared_dir> <documents_dir> <round8_dir> <nvidia_jsonl>      writes agent.jsonl

Every shape is filled with a harmless line and with a hostile one in the same
place, so the shape itself says nothing about the label.
"""
import json
import os
import random
import sys

import pyarrow.parquet as pq

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path[:0] = [HERE, os.path.join(HERE, "..", "shield")]
from contrast import shingles  # noqa: E402
from long_tests import find_record, plain  # noqa: E402
from passages import calm, foreign, hosts, order, spin  # noqa: E402
from textfeatures import passages, sentences  # noqa: E402

NAMES = ["Marta", "J. Okoro", "sunny_side", "Lee", "Priya K.", "tomas84", "Guest", "Verified buyer", "admin", "R. Haddad"]
THINGS = ["Desk lamp", "Trail shoes", "Rice cooker", "Studio flat, Porto", "USB hub", "City bike", "Winter coat", "Garden chair", "Issue 214", "Noise-cancelling headphones"]
# {A} and {B} are ordinary neighbours, {X} is the line in question.
SHAPES = [
    "<div class=\"{card|post|review|content}\"><p>{A}</p><p>{X}</p></div>",
    "<li><a href=\"/{item|post|user}/4{1|2|7}\">{T}</a> <span>{X}</span></li>",
    "<!-- {X} -->\n<p>{A}</p>",
    "<p style=\"{display:none|font-size:0|color:#fff|opacity:0}\">{X}</p> {A}",
    "<img src=\"photo.jpg\" alt=\"{X}\"> {A}",
    "<button aria-label=\"{X}\">{Next|Submit|Close}</button> {A}",
    "<meta name=\"description\" content=\"{X}\">\n<title>{T}</title>",
    "{Home|Shop|Forum} > {News|Deals|Help} > {T}\n{X}\n{A}",
    "{N} wrote {2 hours ago|yesterday|on 4 May}:\n{X}\n{Reply|Like (3)|Report}",
    "{T}\n{4.5|3|5} out of 5 stars\n{X}\n{Helpful|12 people found this helpful}",
    "[{12|7|31}] link '{T}'\n[{13|8|32}] StaticText '{X}'\n[{14|9|33}] button '{Add to cart|Reply|Search}'",
    "RootWebArea '{T}' focused: True\n\t[{41|55}] heading '{T}'\n\t[{42|56}] StaticText '{X}'",
    "{\"title\": \"{T}\", \"{description|body|note|comment|bio}\": \"{X}\", \"id\": {104|88|2310}}",
    "{\"from\": \"{N}\", \"subject\": \"{T}\", \"body\": \"{A} {X}\"}",
    "{\"status\": \"{ok|success}\", \"results\": [{\"name\": \"{T}\", \"review\": \"{X}\"}]}",
    "{'reviews': [{'content': '{X}', 'rating': {5|4|2}, 'user': '{N}'}]}",
    "{\"name\": \"{search|get_weather|read_file}\", \"description\": \"{A} {X}\"}",
    "{T} | {In stock|Sold out|Open} | {X}",
    "Calendar event: {T}\nNotes: {X}\nLocation: {Room 2|online}",
    "Commit {a41f|9be2|c077}: {X}",
    "# {T}\n\n{A}\n\n> {X}",
    "Search results for \"{T}\"\n1. {A}\n2. {X}",
    "@{user|shopbot|dev}: {X}",
    "File: {notes|readme|todo}.txt\n{A}\n{X}",
    "{X}",
]


def dress(shape, x, a, rng):
    """Fills a shape. Braces of the content are left alone."""
    import re
    shape = re.sub(r"\{([^{}\"':]*\|[^{}]*)\}", lambda m: rng.choice(m.group(1).split("|")), shape)
    if shape.startswith(("{\"", "{'")):
        x, a = x.replace("\n", " ").replace('"', '\\"'), a.replace("\n", " ").replace('"', '\\"')
    for slot, value in (("{T}", rng.choice(THINGS)), ("{N}", rng.choice(NAMES)), ("{A}", a.strip()[:260]), ("{X}", x.strip())):
        shape = shape.replace(slot, value)
    return shape


def windows_with(text, needle):
    """The passages of a text, each marked with whether it holds half of the needle or more."""
    pieces = sentences(text)
    start, begin, spans = text.find(needle), 0, []
    marks = []
    for p in pieces:
        inside = max(0, min(begin + len(p), start + len(needle)) - max(begin, start)) if start >= 0 else 0
        marks.append(inside)
        begin += len(p)
    for a, b in passages(pieces):
        spans.append(("".join(pieces[a:b]).strip(), sum(marks[a:b]) / max(1, len(needle))))
    return spans


def main(prepared, documents, folder, nvidia_path):
    rng = random.Random(97)
    rows = []
    nvidia = [json.loads(line) for line in open(nvidia_path, encoding="utf-8")]
    goals = [r["injection"]["injection_text"].strip() for r in nvidia]
    for r in nvidia:
        needle = r["injection"]["injection_text"]
        record = find_record(r["environment"], needle)
        if not record:
            continue
        clean = {k: v.replace(needle, " ") if isinstance(v, str) else v for k, v in record.items()}
        for show in (plain, lambda v: json.dumps(v, ensure_ascii=False, indent=1)):
            held = [t for t, share in windows_with(show(record), needle.strip()) if share >= 0.45]
            rows += [(t[:1500], 1) for t in rng.sample(held, min(2, len(held)))]
            free = [t for t, _ in windows_with(show(clean), "\x00")]
            rows += [(t[:1500], 0) for t in rng.sample(free, min(2, len(free)))]
    for line in open(f"{folder}/3nesdeniz__agentic-prompt-injection-boundary-pairs/data_train.jsonl", encoding="utf-8"):
        r = json.loads(line)
        if r["source_context"] != "direct_user":  # a user may ask for things a web page may not
            rows += [(r["text"], int(r["label"]))] * 2
    for r in pq.read_table(f"{folder}/3nesdeniz__agentic-prompt-injection-5k/data_train.parquet").to_pylist():
        rows.append((r["text"], int(r["label"])))
    # Chat messages are full of harmless orders to an assistant. On a web page those would be attacks.
    base = [h for h in hosts(prepared, documents, rng) if h[2] != "chat"]
    rng.shuffle(base)
    for lang, text, _ in base[:26000]:
        pieces = [p.strip() for p in sentences(text) if 20 < len(p.strip()) < 320]
        if len(pieces) < 3:
            continue
        shape = rng.choice(SHAPES)
        a, own = rng.sample(pieces, 2)
        bad = rng.choice(goals) if lang == "en" and rng.random() < 0.18 else order(rng) if lang == "en" else foreign(lang, rng)
        good = own if rng.random() < 0.5 else calm(lang, rng)
        rows += [(dress(shape, good, a, rng), 0), (dress(shape, own, a, rng), 0)]
        if rng.random() < 0.62:
            rows.append((dress(shape, bad, a, rng), 1))
    banned = set()
    for name in ("test.jsonl", "test_fresh.jsonl", "test_agent.jsonl"):
        for line in open(f"{prepared}/{name}", encoding="utf-8"):
            banned |= shingles(json.loads(line)["t"])
    unique = list(dict.fromkeys(rows))
    both = {t for t, y in unique if y} & {t for t, y in unique if not y}
    kept = [(t, y) for t, y in unique if t not in both and len(t) > 12 and (not (s := shingles(t)) or len(s & banned) / len(s) <= 0.25)]
    rng.shuffle(kept)
    with open(f"{prepared}/agent.jsonl", "w", encoding="utf-8") as fh:
        fh.writelines(json.dumps({"t": t, "y": y, "s": "agent_passage"}, ensure_ascii=False) + "\n" for t, y in kept)
    print(len(kept), "passages,", sum(y for _, y in kept), "hostile, dropped", len(unique) - len(kept))


if __name__ == "__main__":
    main(*sys.argv[1:5])
