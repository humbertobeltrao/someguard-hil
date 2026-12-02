#!/usr/bin/env python3
"""
load_example.py -- minimal loader for the HIL-SOME/IP dataset: concatenate the per-session features,
build sliding windows, and make a train/val/test split. NumPy only. Run from the dataset root.

    python3 load_example.py --features "features/*.npz"
"""
import argparse
import glob
import json
import os

import numpy as np

CLASSES = ["Normal", "ErrorOnEvent", "ErrorOnError", "MissingRequest", "MissingResponse"]


def windows_per_capture(y, seq_len, stride):
    """Window start offsets and labels within one capture (window label = any attack packet in it)."""
    starts, labels = [], []
    for s in range(0, len(y) - seq_len + 1, stride):
        starts.append(s)
        labels.append(int(y[s:s + seq_len].max()))
    return np.asarray(starts), np.asarray(labels)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", default="features/*.npz")
    ap.add_argument("--config", default="splits/split_config.json")
    a = ap.parse_args()

    cfg = {"seq_len": 128, "stride": 5, "block": 3000, "split_seed": 42,
           "split_ratio": {"train": 0.7, "val": 0.1, "test": 0.2}}
    if os.path.exists(a.config):
        cfg.update(json.load(open(a.config)))
    seq_len, stride, block, seed = cfg["seq_len"], cfg["stride"], cfg["block"], cfg["split_seed"]
    ratio = cfg["split_ratio"]

    rng = np.random.default_rng(seed)
    parts = {s: {"X": [], "y": []} for s in ("train", "val", "test")}
    pattern = (["train"] * int(ratio["train"] * 10) + ["val"] * int(ratio["val"] * 10)
               + ["test"] * int(ratio["test"] * 10)) or ["train"]

    for f in sorted(glob.glob(a.features)):
        d = np.load(f)
        X, y = d["X"].astype(np.float32), d["y"].astype(np.int64)
        n_blocks = int(np.ceil(len(y) / block))
        order = [pattern[i % len(pattern)] for i in range(n_blocks)]
        rng.shuffle(order)
        for b, split in enumerate(order):
            xb, yb = X[b * block:(b + 1) * block], y[b * block:(b + 1) * block]
            if len(yb) < seq_len:
                continue
            st, lab = windows_per_capture(yb, seq_len, stride)
            parts[split]["X"].append(xb[st[:, None] + np.arange(seq_len)])
            parts[split]["y"].append(lab)

    for s in parts:
        X = np.concatenate(parts[s]["X"]) if parts[s]["X"] else np.empty((0, seq_len, 58), np.float32)
        y = np.concatenate(parts[s]["y"]) if parts[s]["y"] else np.empty((0,), np.int64)
        parts[s] = (X, y)
        print(f"{s:5s} {len(y):7d} windows  per class {np.bincount(y, minlength=5).tolist()}")

    # per-byte min-max scaling fit on training packets (as used for the paper models)
    Xtr = parts["train"][0]
    flat = Xtr.reshape(-1, Xtr.shape[-1]) if len(Xtr) else np.zeros((1, 58), np.float32)
    lo, hi = flat.min(0), flat.max(0)
    rng_ = np.where(hi > lo, hi - lo, 1.0)
    print(f"\nscaler fit on {len(flat)} training packets; apply (X - lo) / (hi - lo) to every split.")
    print("returned arrays: parts['train'|'val'|'test'] = (X[N,128,58], y[N]); lo/hi for scaling.")


if __name__ == "__main__":
    main()
