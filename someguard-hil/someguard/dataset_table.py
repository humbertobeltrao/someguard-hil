#!/usr/bin/env python3
"""
dataset_table.py -- per-class Train/Val/Test distribution of the bench (HIL-SOME/IP) windows,
in the same format as Table 4 of the paper (window counts, Train/Val combined vs Test).

Uses the identical split, block size, stride and seed as train_bench.py, so the numbers match the
data the models were actually trained and tested on. Pass --test-captures to describe the
held-out-session protocol instead of the mixed block split.

Usage (anywhere with the features; numpy only):
    python3 dataset_table.py --features "data/features/*.npz"                 # mixed split
    python3 dataset_table.py --features "data/features/*.npz" --test-captures s06 n02
Outputs: prints the table and writes <out>.tex (default hil_distribution.tex) + <out>.csv.
"""
import argparse
import glob
import os
import sys

import numpy as np

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import train_bench as tb   # noqa: E402

PRETTY = {"Normal": "Normal", "ErrorOnEvent": "Error on Event", "ErrorOnError": "Error on Error",
          "MissingRequest": "Missing Request", "MissingResponse": "Missing Response"}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", nargs="+", required=True)
    ap.add_argument("--out", default="hil_distribution")
    ap.add_argument("--test-captures", nargs="*", default=[])
    ap.add_argument("--block", type=int, default=3000)
    ap.add_argument("--stride", type=int, default=5)
    ap.add_argument("--seq-len", type=int, default=128)
    ap.add_argument("--split-seed", type=int, default=42)
    a = ap.parse_args()

    paths = [p for g in a.features for p in glob.glob(g)]
    caps = tb.load(paths)
    sp = tb.split_blocks(caps, a.block, a.split_seed, a.test_captures)
    counts = {}
    for split, blocks in sp.items():
        _, _, labels = tb.windows(blocks, a.seq_len, a.stride)
        counts[split] = np.bincount(labels, minlength=len(tb.CLASSES))

    tv = counts["train"] + counts["val"]          # Train/Val combined, as in Table 4
    te = counts["test"]
    classes = tb.CLASSES

    # text
    print(f"{'Class':<18}{'Train/Val':>12}{'Test':>10}")
    for i, c in enumerate(classes):
        print(f"{PRETTY[c]:<18}{tv[i]:>12,}{te[i]:>10,}")
    print(f"{'Total':<18}{tv.sum():>12,}{te.sum():>10,}")

    # csv
    with open(a.out + ".csv", "w") as f:
        f.write("Class,Train/Val,Test\n")
        for i, c in enumerate(classes):
            f.write(f"{PRETTY[c]},{tv[i]},{te[i]}\n")
        f.write(f"Total,{tv.sum()},{te.sum()}\n")

    # latex (Table 4 style, single dataset)
    with open(a.out + ".tex", "w") as f:
        f.write("\\begin{tabular}{@{}lrr@{}}\n\\toprule\n")
        f.write(" & \\multicolumn{2}{c}{HIL-SOME/IP} \\\\\n\\cmidrule(lr){2-3}\n")
        f.write("Class & Train/Val & Test \\\\\n\\midrule\n")
        for i, c in enumerate(classes):
            f.write(f"{PRETTY[c]} & {tv[i]:,} & {te[i]:,} \\\\\n")
        f.write("\\midrule\n")
        f.write(f"Total & {tv.sum():,} & {te.sum():,} \\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")
    proto = f"held-out sessions {a.test_captures}" if a.test_captures else "mixed block split"
    print(f"\nprotocol: {proto}; windows of {a.seq_len} packets, stride {a.stride}")
    print(f"wrote {a.out}.tex and {a.out}.csv")


if __name__ == "__main__":
    main()
