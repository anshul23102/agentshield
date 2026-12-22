"""Exports the fine-tuned encoder to one int8 ONNX file (about 23 MB).

    python training/export_encoder.py <trained dir> <base model dir> shield/models
"""
import os
import shutil
import sys
import tempfile

os.environ["ORT_DISABLE_TELEMETRY"] = "1"  # before onnxruntime is imported
import torch  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from train_encoder import Classifier  # noqa: E402


def main(trained, base, out):
    from onnxruntime.quantization import QuantType, quantize_dynamic

    model = Classifier(base)
    model.load_state_dict(torch.load(f"{trained}/model.pt", map_location="cpu"))
    model.eval()
    ids = torch.randint(1000, 20000, (2, 16))
    mask = torch.ones_like(ids)
    axes = {"input_ids": {0: "batch", 1: "tokens"}, "attention_mask": {0: "batch", 1: "tokens"}, "logit": {0: "batch"}}
    with tempfile.TemporaryDirectory() as tmp:
        full = f"{tmp}/full.onnx"
        torch.onnx.export(model, (ids, mask), full, input_names=["input_ids", "attention_mask"], output_names=["logit"],
                          dynamic_axes=axes, opset_version=17, dynamo=False)
        quantize_dynamic(full, f"{out}/semantic.onnx", weight_type=QuantType.QInt8, per_channel=True)
    shutil.copy(f"{trained}/tokenizer.json", f"{out}/tokenizer.json")
    print("exported", round(os.path.getsize(f"{out}/semantic.onnx") / 1e6, 1), "MB")


if __name__ == "__main__":
    main(*sys.argv[1:4])
