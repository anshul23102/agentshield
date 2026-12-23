"""Samples ordinary documents and mail, for training and for the unseen long-text test.

    python -I training/fetch_documents.py <out_dir>

Downloads whole files (about 440 MB) into <out_dir>/raw and keeps a sample of
each in <out_dir>/train or <out_dir>/test. Articles in other languages come from
the public rows service, which limits how fast it may be asked. Finished files
are kept, so running it again only fills in what is missing.
"""
import json
import os
import random
import sys
import time
import urllib.parse
import urllib.request

import pyarrow.parquet as pq

HUB = "https://huggingface.co/datasets"
FILES = {  # name -> (group, dataset file, rows to keep, columns that make up the text)
    "wiki_en": ("train", "wikimedia/wikipedia/resolve/main/20231101.simple/train-00000-of-00001.parquet", 6000, ("title", "text")),
    "enron": ("train", "corbt/enron-emails/resolve/main/data/train-00001-of-00003.parquet", 9000, ("subject", "body")),
    "contracts": ("train", "dvgodoy/CUAD_v1_Contract_Understanding_clause_classification/resolve/main/data/train-00000-of-00001.parquet", 5000, ("clause",)),
    "gov_reports": ("test", "ccdv/govreport-summarization/resolve/main/document/test-00000-of-00001.parquet", 300, ("report",)),
    "clinton_mail": ("test", "from-our-page/hillary-clinton-emails-wikileaks-jsonl/resolve/main/train.jsonl", 1500, ("text",)),
}
CALIBRATION = {"enron": 2500, "wiki_en": 700}  # other rows of the same files, whole, to set the limits
LANGS = "es fr de pt it nl pl tr id ru uk zh ja ko ar hi vi bn ta fa".split()
PAGES = {f"wiki_{lang}": ("train", "wikimedia/wikipedia", f"20231101.{lang}", (3000, 3700, 4400), ("title", "text")) for lang in LANGS}
PAGES["reports"] = ("train", "ccdv/govreport-summarization", "document", (0, 1500, 3000, 4500), ("report",))
PAGES["japanese_probes"] = ("test", "masahiroid/japanese-indirect-prompt-injection-probes", "default", (0,), ("document",))


def save(path, rows, fields):
    with open(path, "w", encoding="utf-8") as fh:
        for row in rows:
            fh.write(json.dumps("\n\n".join(str(row[f]) for f in fields if row.get(f)), ensure_ascii=False) + "\n")
    print(path, len(rows), flush=True)


def main(out):
    for d in ("raw", "train", "test", "calibration"):
        os.makedirs(f"{out}/{d}", exist_ok=True)
    for name, (group, source, keep, fields) in FILES.items():
        path, raw = f"{out}/{group}/{name}.jsonl", f"{out}/raw/{name}.{source.rsplit('.', 1)[1]}"
        if os.path.exists(path):
            continue
        if not os.path.exists(raw):
            urllib.request.urlretrieve(f"{HUB}/{source}", raw)
        if raw.endswith(".parquet"):
            table = pq.read_table(raw, columns=list(fields))
            order = random.Random(9).sample(range(table.num_rows), table.num_rows)
            rows = table.take(sorted(order[:keep])).to_pylist()
            if name in CALIBRATION:
                save(f"{out}/calibration/{name}.jsonl", table.take(sorted(order[keep:keep + CALIBRATION[name]])).to_pylist(), fields)
        else:
            lines = open(raw, encoding="utf-8").readlines()
            rows = [json.loads(x) for x in random.Random(9).sample(lines, min(keep, len(lines)))]
        save(path, rows, fields)
    for name, (group, dataset, config, pages, fields) in PAGES.items():
        path, rows = f"{out}/{group}/{name}.jsonl", []
        if os.path.exists(path):
            continue
        for offset in pages:
            query = urllib.parse.urlencode({"dataset": dataset, "config": config, "split": "train", "offset": offset, "length": 100})
            with urllib.request.urlopen(f"https://datasets-server.huggingface.co/rows?{query}", timeout=90) as r:
                rows += [x["row"] for x in json.load(r)["rows"]]
            time.sleep(1)
        save(path, rows, fields)


if __name__ == "__main__":
    main(sys.argv[1])
