#!/usr/bin/env python3
"""
baselines_bench.py -- run the paper's baseline architectures on the testbed data, so the bench
comparison matches the offline comparison (SOMEGuard vs. SimpleRNN of [1] vs. SAID transformer [3], ...).

It reuses:
  * train_bench.py      for loading the bench .npz features, the per-capture block split, windowing,
                        masking and MinMax scaling (so every model sees the IDENTICAL train/val/test
                        windows and preprocessing as SOMEGuard);
  * someguard_arch_seeds.py  for the baseline architectures and the multi-seed sweep / LaTeX summary
                        (RNN_ref = SimpleRNN of [1], SAID_tf = SAID [3], LSTM, GRU = SOMEGuard, ...).

Unlike train_bench.py (which streams windows to keep memory low), the sweep needs materialized window
arrays. The bench data is small, but materialized windows are ~29 KB each, so cap with --max-train-windows
if needed (subsamples the training windows only; val/test are kept whole).

Usage (notebook or Colab, same env as train_bench.py; needs someguard_arch_seeds.py on the path):
    python3 baselines_bench.py --features "features/*.npz" --out bench_baselines \
        --models RNN_ref LSTM GRU SAID_tf --seeds 0 1 2
    # held-out-session protocol, matching train_bench --test-captures:
    python3 baselines_bench.py --features "features/*.npz" --out bench_baselines_heldout \
        --test-captures s06 n02 --models RNN_ref LSTM GRU SAID_tf --seeds 0 1 2

Outputs in --out: runs.csv, summary.csv, arch_seeds.tex (mean +/- std, worst seed) -- a drop-in comparison
table for the bench section.
"""
import argparse
import glob
import importlib.util
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)                       # train_bench.py (same folder)


def load_module(name, extra_dirs):
    """Import `name` from the usual places or any of extra_dirs."""
    try:
        return __import__(name)
    except ImportError:
        pass
    for d in extra_dirs:
        p = os.path.join(d, name + ".py")
        if os.path.exists(p):
            spec = importlib.util.spec_from_file_location(name, p)
            m = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(m)
            return m
    raise ImportError(f"{name}.py not found (pass --arch-seeds-dir with its location). Looked in: {extra_dirs}")


def materialize(packets, starts, labels, seq_len, max_windows=None, seed=0):
    if max_windows and len(starts) > max_windows:
        idx = np.random.default_rng(seed).choice(len(starts), max_windows, replace=False)
        idx.sort()
        starts, labels = starts[idx], labels[idx]
    X = packets[starts[:, None] + np.arange(seq_len)]
    return X.astype(np.float32), labels.astype(np.int64)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", nargs="+", required=True)
    ap.add_argument("--out", default="bench_baselines")
    ap.add_argument("--models", nargs="+",
                    default=["RNN_ref", "LSTM", "GRU", "SAID_tf"],
                    help="arch_seeds model names; GRU = SOMEGuard, RNN_ref = [1], SAID_tf = [3]")
    ap.add_argument("--seeds", nargs="+", type=int, default=[0, 1, 2])
    ap.add_argument("--test-captures", nargs="*", default=[])
    ap.add_argument("--mask", nargs="+", default=["ip_misc", "udp_misc"])
    ap.add_argument("--seq-len", type=int, default=128)
    ap.add_argument("--stride", type=int, default=5)
    ap.add_argument("--block", type=int, default=3000)
    ap.add_argument("--split-seed", type=int, default=42)
    ap.add_argument("--max-train-windows", type=int, default=None,
                    help="cap materialized training windows to bound memory (val/test kept whole)")
    ap.add_argument("--arch-seeds-dir", nargs="*", default=[],
                    help="extra dirs to find someguard_arch_seeds.py (default: cwd, this folder, parents)")
    ap.add_argument("--epochs", type=int, default=None, help="override arch_seeds EPOCHS (e.g. for a quick run)")
    ap.add_argument("--patience", type=int, default=None)
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    tb = load_module("train_bench", [HERE])
    search = list(a.arch_seeds_dir) + [os.getcwd(), HERE,
                                       os.path.dirname(HERE), os.path.dirname(os.path.dirname(HERE))]
    arch = load_module("someguard_arch_seeds", search)
    if a.epochs:
        arch.EPOCHS = a.epochs
    if a.patience:
        arch.PATIENCE = a.patience

    paths = [p for g in a.features for p in glob.glob(g)]
    caps = tb.load(paths)
    mask = sorted(set(i for m in a.mask for i in tb.MASKS[m]))
    sp = tb.split_blocks(caps, a.block, a.split_seed, a.test_captures)
    data = {s: tb.windows(b, a.seq_len, a.stride) for s, b in sp.items()}

    lo = data["train"][0].min(0); hi = data["train"][0].max(0)
    lo[mask], hi[mask] = 0.0, 0.0
    rng_ = np.where(hi > lo, hi - lo, 1.0)

    def prep(split, cap=None):
        packets, starts, labels = data[split]
        X, y = materialize(packets, starts, labels, a.seq_len, cap, a.split_seed)
        X = np.clip((X - lo) / rng_, 0, 1).astype(np.float32)
        X[:, :, mask] = 0.0
        return X, y

    Xtr, ytr = prep("train", a.max_train_windows)
    Xva, yva = prep("val")
    Xte, yte = prep("test")
    for nm, y in [("train", ytr), ("val", yva), ("test", yte)]:
        print(f"{nm}: {len(y)} windows, per class {np.bincount(y, minlength=len(tb.CLASSES)).tolist()}")

    arch.run_sweep(Xtr, ytr, Xva, yva, Xte, yte,
                   models=tuple(a.models), seeds=tuple(a.seeds), out_dir=a.out,
                   class_names=tb.CLASSES, weighted_val=True)
    print(f"\nwrote {a.out}/summary.csv and {a.out}/arch_seeds.tex")


if __name__ == "__main__":
    main()
