#!/usr/bin/env python3
"""
latency_report.py -- build the throughput / worst-case-latency table from a SOMEGuard load test.

Joins, by wall-clock time:
  * latency_<t>.csv   (one row per classified window: t, infer_ms, detect_ms, class, prob)
  * resource_<t>.csv  (one row per second: pps_in, win_s, drops_total/interval, pkt_proc_us, cpu_core_pct, rss_mb)
  * loadphases.jsonl  (one line per offered rate: rate, t0, t1, achieved_pps)   [from load_gen.py]

and reports, per offered load, the achieved packet rate, windows/s, per-window inference and end-to-end
detection latency (mean / p99 / p99.9 / max), capture drops, CPU and RSS. Emits a CSV, a text table and a
LaTeX table ready for the paper.

Usage (notebook, after copying the logs off the Pi):
    python3 latency_report.py --latency latency_20261126_1012.csv --resource resource_20261126_1012.csv \
        --loadphases loadphases.jsonl --out loadtest
If --loadphases is omitted, the whole run is reported as a single row.
"""
import argparse
import json
import os

import numpy as np


def load_csv(path):
    rows = {}
    with open(path) as f:
        head = f.readline().strip().split(",")
        cols = {h: [] for h in head}
        for line in f:
            vals = line.rstrip("\n").split(",")
            if len(vals) != len(head):
                continue
            for h, v in zip(head, vals):
                cols[h].append(v)
    for h in cols:
        try:
            rows[h] = np.asarray(cols[h], dtype=float)
        except ValueError:
            rows[h] = np.asarray(cols[h])
    return rows


def pct(v, q):
    return float(np.percentile(v, q)) if len(v) else float("nan")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--latency", required=True)
    ap.add_argument("--resource", required=True)
    ap.add_argument("--loadphases", default=None)
    ap.add_argument("--out", default="loadtest")
    ap.add_argument("--settle", type=float, default=3.0, help="seconds to drop at the start of each phase")
    a = ap.parse_args()

    lat = load_csv(a.latency)
    rescsv = load_csv(a.resource)
    lt, infer, detect = lat["t"], lat["infer_ms"], lat["detect_ms"]
    rt = rescsv["t"]

    if a.loadphases and os.path.exists(a.loadphases):
        phases = [json.loads(l) for l in open(a.loadphases) if l.strip()]
    else:
        phases = [{"rate": "all", "t0": float(min(lt.min(), rt.min())), "t1": float(max(lt.max(), rt.max())),
                   "achieved_pps": float("nan")}]

    rows = []
    for ph in phases:
        t0, t1 = ph["t0"] + a.settle, ph["t1"]
        lm = (lt >= t0) & (lt <= t1)
        rm = (rt >= t0) & (rt <= t1)
        if lm.sum() == 0:
            continue
        inf, det = infer[lm], detect[lm]
        drops = float(rescsv["drops_interval"][rm].sum()) if "drops_interval" in rescsv else float("nan")
        row = {
            "offered_pps": ph["rate"],
            "achieved_pps": round(ph.get("achieved_pps", float("nan")), 1),
            "proc_pps": round(float(rescsv["pps_in"][rm].mean()), 1) if rm.sum() else float("nan"),
            "windows_s": round(float(rescsv["win_s"][rm].mean()), 1) if rm.sum() else float("nan"),
            "infer_mean": round(float(inf.mean()), 3), "infer_p99": round(pct(inf, 99), 3),
            "infer_p999": round(pct(inf, 99.9), 3), "infer_max": round(float(inf.max()), 3),
            "detect_mean": round(float(det.mean()), 3), "detect_p99": round(pct(det, 99), 3),
            "detect_max": round(float(det.max()), 3),
            "pkt_proc_us": round(float(rescsv["pkt_proc_us"][rm].mean()), 2) if rm.sum() else float("nan"),
            "drops": int(drops) if drops == drops else 0,
            "cpu_core_pct": round(float(rescsv["cpu_core_pct"][rm].mean()), 1) if rm.sum() else float("nan"),
            "rss_mb": round(float(rescsv["rss_mb"][rm].max()), 1) if rm.sum() else float("nan"),
        }
        rows.append(row)

    # CSV
    keys = list(rows[0].keys())
    with open(a.out + ".csv", "w") as f:
        f.write(",".join(keys) + "\n")
        for r in rows:
            f.write(",".join(str(r[k]) for k in keys) + "\n")

    # text table
    hdr = f"{'offered':>8} {'proc':>7} {'win/s':>7} {'inf_mean':>8} {'inf_p99':>8} {'inf_p999':>8} " \
          f"{'inf_max':>8} {'det_max':>8} {'drops':>6} {'cpu%':>6} {'rssMB':>6}"
    print(hdr)
    print("-" * len(hdr))
    for r in rows:
        print(f"{str(r['offered_pps']):>8} {r['proc_pps']:>7} {r['windows_s']:>7} {r['infer_mean']:>8} "
              f"{r['infer_p99']:>8} {r['infer_p999']:>8} {r['infer_max']:>8} {r['detect_max']:>8} "
              f"{r['drops']:>6} {r['cpu_core_pct']:>6} {r['rss_mb']:>6}")

    # LaTeX
    with open(a.out + ".tex", "w") as f:
        f.write("\\begin{tabular}{@{}rrrrrrrr@{}}\n\\toprule\n")
        f.write("Offered & Processed & Windows & \\multicolumn{3}{c}{Inference (ms)} & Max det. & Drops \\\\\n")
        f.write("(pkt/s) & (pkt/s) & /s & mean & p99.9 & max & (ms) & \\\\\n\\midrule\n")
        for r in rows:
            f.write(f"{r['offered_pps']} & {r['proc_pps']:.0f} & {r['windows_s']:.0f} & "
                    f"{r['infer_mean']:.2f} & {r['infer_p999']:.2f} & {r['infer_max']:.2f} & "
                    f"{r['detect_max']:.2f} & {r['drops']} \\\\\n")
        f.write("\\bottomrule\n\\end{tabular}\n")
    print(f"\nwrote {a.out}.csv, {a.out}.tex")
    tot_drops = sum(r["drops"] for r in rows)
    print(f"total capture drops across all rates: {tot_drops}")


if __name__ == "__main__":
    main()
