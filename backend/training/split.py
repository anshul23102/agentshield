"""One fixed rule decides which rows are reserved for calibration (5%), so every
training script leaves out exactly the same ones."""
import zlib


def is_calibration(text: str) -> bool:
    return zlib.crc32(text[:2000].encode("utf-8", "surrogatepass")) % 20 == 0
