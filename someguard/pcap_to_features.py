#!/usr/bin/env python3
"""
pcap_to_features.py -- bench pcap + ground-truth logs -> SOMEGuard packet features and labels.

Feature format = SAID-SOME/IP format used in the paper (SAID.ipynb, results_v2):
    one row per SOME/IP packet = first 58 bytes of the frame
    (Ethernet 0-13 | IPv4 14-33 | UDP 34-41 | SOME/IP header 42-57), raw byte values 0..255.

Packet labels (class ids):
    0 Normal | 1 ErrorOnEvent | 2 ErrorOnError | 3 MissingRequest | 4 MissingResponse
  * injected packets: matched one-to-one to attacker.py log lines (same addresses/ports/SOME/IP header,
    nearest timestamp within --tol seconds);
  * MissingResponse: the REQUEST that ECU B deliberately left unanswered (ecu_b_service drop log).

Usage (notebook or Colab; numpy only):
    python3 pcap_to_features.py --pcap captures/20261123_s01.pcap \
        --logs logs/attacks.jsonl logs/missing_response.jsonl --out features/
Writes features/<name>.npz with X (N,58) uint8, y (N,) int8, t (N,) float64 and per-packet header fields.
"""
import argparse
import json
import os
import struct
from collections import defaultdict

import numpy as np

CLASSES = ["Normal", "ErrorOnEvent", "ErrorOnError", "MissingRequest", "MissingResponse"]
ATTACK_ID = {"error_on_event": 1, "error_on_error": 2, "missing_request": 3, "missing_response": 4}
N_BYTES = 58
SD_SERVICE = 0xFFFF


def read_pcap(path):
    """Yields (timestamp, frame bytes) from a classic pcap file (micro- or nanosecond, any endianness)."""
    with open(path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        magic = gh[:4]
        table = {b"\xd4\xc3\xb2\xa1": ("<", 1e-6), b"\xa1\xb2\xc3\xd4": (">", 1e-6),
                 b"\x4d\x3c\xb2\xa1": ("<", 1e-9), b"\xa1\xb2\x3c\x4d": (">", 1e-9)}
        if magic not in table:
            raise ValueError(f"{path}: not a classic pcap file (pcapng? write with tcpdump -w, or convert "
                             f"with: editcap -F pcap in.pcapng out.pcap)")
        end, frac = table[magic]
        linktype = struct.unpack(end + "I", gh[20:24])[0]
        if linktype != 1:
            raise ValueError(f"{path}: link type {linktype}, expected Ethernet (1); capture on br0, not 'any'")
        rec = struct.Struct(end + "IIII")
        while True:
            h = f.read(16)
            if len(h) < 16:
                return
            sec, sub, incl, _ = rec.unpack(h)
            data = f.read(incl)
            if len(data) < incl:
                return
            yield sec + sub * frac, data


def parse(frame):
    """SOME/IP-over-UDP/IPv4 header fields, or None if the frame does not fit the 58-byte layout."""
    if len(frame) < N_BYTES or frame[12:14] != b"\x08\x00":
        return None
    if frame[14] != 0x45 or frame[23] != 17:          # IPv4 without options, UDP
        return None
    sport, dport = struct.unpack(">HH", frame[34:38])
    srv, meth, length, client, sess, pv, iv, mt, rc = struct.unpack(">HHIHHBBBB", frame[42:58])
    if pv != 1:
        return None
    return dict(src_ip=".".join(map(str, frame[26:30])), dst_ip=".".join(map(str, frame[30:34])),
                sport=sport, dport=dport, service=srv, method=meth, length=length, client=client,
                session=sess, iface_ver=iv, msg_type=mt, retcode=rc)


def load_logs(paths):
    out = []
    for p in paths:
        if not os.path.exists(p):
            print(f"  (log not found, skipped: {p})")
            continue
        with open(p) as f:
            for line in f:
                line = line.strip()
                if line:
                    out.append(json.loads(line))
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pcap", nargs="+", required=True)
    ap.add_argument("--logs", nargs="*", default=[], help="attacks.jsonl (notebook), missing_response.jsonl (ECU B)")
    ap.add_argument("--out", default="features")
    ap.add_argument("--tol", type=float, default=0.5, help="max |t_packet - t_log| in seconds")
    ap.add_argument("--no-sd", action="store_true", help="drop Service Discovery packets (service 0xFFFF)")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)
    logs = load_logs(a.logs)

    for pcap in a.pcap:
        name = os.path.splitext(os.path.basename(pcap))[0]
        X, T, F = [], [], []
        skipped = 0
        for ts, frame in read_pcap(pcap):
            h = parse(frame)
            if h is None or (a.no_sd and h["service"] == SD_SERVICE):
                skipped += 1
                continue
            X.append(np.frombuffer(frame[:N_BYTES], dtype=np.uint8))
            T.append(ts)
            F.append(h)
        if not X:
            print(f"{name}: no SOME/IP packets"); continue
        X, T = np.stack(X), np.asarray(T)
        y = np.zeros(len(X), dtype=np.int8)
        t0, t1 = T[0] - a.tol, T[-1] + a.tol

        # index packets by header key
        inj_idx, req_idx = defaultdict(list), defaultdict(list)
        for i, h in enumerate(F):
            inj_idx[(h["src_ip"], h["dst_ip"], h["sport"], h["dport"], h["service"], h["method"],
                     h["client"], h["session"], h["msg_type"])].append(i)
            if h["msg_type"] == 0x00:
                req_idx[(h["service"], h["method"], h["client"], h["session"])].append(i)

        matched, unmatched = defaultdict(int), defaultdict(int)
        for e in sorted((e for e in logs if t0 <= e["t"] <= t1), key=lambda e: e["t"]):
            cls = ATTACK_ID[e["attack"]]
            if e["attack"] == "missing_response":
                cands = req_idx.get((e["service"], e["method"], e["client"], e["session"]), [])
            else:
                cands = inj_idx.get((e["src_ip"], e["dst_ip"], e["sport"], e["dport"], e["service"], e["method"],
                                     e["client"], e["session"], e["msg_type"]), [])
            best, best_dt = None, a.tol
            for i in cands:
                dt = abs(T[i] - e["t"])
                if y[i] == 0 and dt <= best_dt:
                    best, best_dt = i, dt
            if best is None:
                unmatched[e["attack"]] += 1
            else:
                y[best] = cls
                matched[e["attack"]] += 1

        cols = {k: np.array([h[k] for h in F]) for k in F[0]}
        np.savez_compressed(os.path.join(a.out, name + ".npz"), X=X, y=y, t=T, **cols)
        counts = np.bincount(y, minlength=len(CLASSES))
        print(f"{name}: {len(X)} SOME/IP packets ({skipped} other frames skipped), "
              f"{(T[-1] - T[0]) / 60:.1f} min")
        print("  packet labels: " + ", ".join(f"{c}={n}" for c, n in zip(CLASSES, counts)))
        for k in sorted(set(matched) | set(unmatched)):
            print(f"  {k}: {matched[k]} log lines matched, {unmatched[k]} unmatched")
        if sum(unmatched.values()):
            print("  NOTE: unmatched lines usually mean the packet was outside this pcap, or clocks are"
                  " not in sync (check chronyc tracking on all machines).")


if __name__ == "__main__":
    main()
