"""Fine-tunes a small sentence encoder (MiniLM, 22M parameters) as the semantic model.

    python training/train_encoder.py <prepared_dir> <base_model_dir> <out_dir> [exclude_source,...]
"""
import json, math, os, random, sys, time, unicodedata
import numpy as np
import torch
from torch import nn
from transformers import AutoModel, AutoTokenizer

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "shield"))
from textfeatures import windows  # noqa: E402
from split import is_calibration  # noqa: E402
SOURCE_WEIGHT = {("mosscap", 1): 0.5, ("llmail", 1): 0.6, ("itw_jailbreak", 1): 4.0, ("gandalf", 1): 1.5}
CAPS = {("wildchat", 0): 32000, ("oasst", 0): 16000, ("aya", 0): 7000, ("code", 0): 8000, ("mosscap", 1): 15000, ("llmail", 1): 10000}
MAXLEN = 256


class Classifier(nn.Module):
    def __init__(self, base):
        super().__init__()
        self.enc = AutoModel.from_pretrained(base)
        self.head = nn.Linear(self.enc.config.hidden_size, 1)

    def forward(self, input_ids, attention_mask):
        h = self.enc(input_ids=input_ids, attention_mask=attention_mask).last_hidden_state
        m = attention_mask.unsqueeze(-1).to(h.dtype)
        return self.head((h * m).sum(1) / m.sum(1).clamp(min=1)).squeeze(-1)


def main():
    src, base, out = sys.argv[1:4]
    exclude = set(sys.argv[4].split(",")) if len(sys.argv) > 4 else set()
    epochs = float(os.getenv("EPOCHS", "2")); bs = 32
    random.seed(0); torch.manual_seed(0); rng = random.Random(0)
    rows = [json.loads(l) for name in ("train", "contrast", "mail", "passages", "agent", "notices") for l in open(f"{src}/{name}.jsonl", encoding="utf-8")]
    rows = [r for r in rows if not is_calibration(r["t"])]
    rng.shuffle(rows)
    share = float(os.getenv("SAMPLE", "1"))  # part of the ordinary rows to use; contrast rows are always kept
    extra = float(os.getenv("PASSAGES", "1"))
    rows = [r for r in rows if r["s"] in ("contrast", "mail", "alarming", "notice") or rng.random() < (1 if r["s"] == "agent_passage" else extra if r["s"].endswith("passage") else share)]
    count, kept = {}, []
    for r in rows:
        k = (r["s"], r["y"]); count[k] = count.get(k, 0) + 1
        if r["s"] not in exclude and count[k] <= CAPS.get(k, 10**9):
            kept.append(r)
    # Keep at most two windows per row and tokenise once: the raw corpus does not
    # need to stay in memory on a small machine.
    tok = AutoTokenizer.from_pretrained(base)
    items = []
    for r in kept:
        w = windows(unicodedata.normalize("NFKC", r["t"]))
        for piece in ([w[0]] if len(w) == 1 else [w[0], rng.choice(w[1:])]):
            items.append((piece, r["y"], SOURCE_WEIGHT.get((r["s"], r["y"]), 1.0) / (1 if len(w) == 1 else 2)))
    del kept, rows
    ids = []
    for i in range(0, len(items), 4000):
        ids += [np.array(x, np.uint16) for x in tok([x[0] for x in items[i:i + 4000]], truncation=True, max_length=MAXLEN)["input_ids"]]
    rows = [(a, y, w) for a, (_, y, w) in zip(ids, items)]
    del items, ids
    dev = torch.device("mps" if torch.backends.mps.is_available() else "cpu")
    model = Classifier(base)
    resume = os.getenv("RESUME")  # continue from a trained model, for example after adding data
    if resume:
        model.load_state_dict(torch.load(f"{resume}/model.pt", map_location="cpu"))
    model = model.to(dev); peak = float(os.getenv("LR", "6e-5"))
    opt = torch.optim.AdamW(model.parameters(), lr=peak, weight_decay=0.01)
    total = int(sum(1 / (48 if len(r[0]) <= 64 else 32 if len(r[0]) <= 128 else 16) for r in rows) * epochs); step = 0; t0 = time.time(); run = 0.0
    print(len(rows), "rows,", total, "steps", flush=True)
    model.train()
    while step < total:
        rng.shuffle(rows)
        for i in range(0, len(rows), bs * 40):  # sort inside large chunks: similar lengths share a batch
            chunk = sorted(rows[i:i + bs * 40], key=lambda x: len(x[0]))
            batches, j = [], 0
            while j < len(chunk):  # cap tokens per batch, not rows, so long texts do not exhaust GPU memory
                take = 48 if len(chunk[min(j + 47, len(chunk) - 1)][0]) <= 64 else 32 if len(chunk[min(j + 31, len(chunk) - 1)][0]) <= 128 else 16
                batches.append(chunk[j:j + take]); j += take
            rng.shuffle(batches)
            for b in batches:
                if step >= total: break
                n = (max(len(x[0]) for x in b) + 31) // 32 * 32  # few distinct shapes keeps the GPU cache small
                ids = np.zeros((len(b), n), np.int64); mask = np.zeros((len(b), n), np.int64)
                for k, x in enumerate(b): ids[k, :len(x[0])] = x[0]; mask[k, :len(x[0])] = 1
                ids, mask = torch.from_numpy(ids).to(dev), torch.from_numpy(mask).to(dev)
                y = torch.tensor([x[1] for x in b], dtype=torch.float32, device=dev) * 0.96 + 0.02
                w = torch.tensor([x[2] for x in b], dtype=torch.float32, device=dev)
                for g in opt.param_groups: g["lr"] = peak * min(1, step / 300) * max(0.03, 1 - step / total)
                loss = (nn.functional.binary_cross_entropy_with_logits(model(ids, mask), y, reduction="none") * w).mean()
                opt.zero_grad(); loss.backward(); nn.utils.clip_grad_norm_(model.parameters(), 1.0); opt.step(); last = loss.item()  # .item() waits for the GPU: queued steps would pile up memory
                step += 1
                if step % 200 == 0: torch.mps.empty_cache()
                if step % 100 == 0:
                    run = 0.9 * run + 0.1 * last if run else last; print(step, total, round(run, 4), round(time.time() - t0), "s", flush=True)
            if step >= total: break
    os.makedirs(out, exist_ok=True)
    model.cpu().eval(); torch.save(model.state_dict(), f"{out}/model.pt"); tok.save_pretrained(out)
    print("done", round(time.time() - t0), "s", flush=True)


if __name__ == "__main__":
    main()
