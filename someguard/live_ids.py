#!/usr/bin/env python3
"""
live_ids.py -- SOMEGuard on the SOMEGuard Pi: live capture on br0 -> 58-byte features -> TFLite GRU
-> alerts to the back end (notebook) + latency log.

Capture: AF_PACKET raw socket on br0 in promiscuous mode, so frames the bridge forwards between ports
are seen exactly once (frames sent by this Pi itself are ignored). Feature extraction, masking, scaling,
window length and stride come from preproc.json written by train_bench.py, so they match training.

Notification stage (paper, Sec. 4): ErrorOnEvent / ErrorOnError -> "info", escalated to "warning" if they
persist; MissingRequest / MissingResponse -> "warning", escalated to "critical" after --escalate
consecutive attack windows of that class.

Setup on the Pi (once):
    python3 -m venv ~/sg-venv && ~/sg-venv/bin/pip install numpy ai-edge-litert
Run (pin SOMEGuard to cores 2-3, leave 0-1 for bridging):
    sudo taskset -c 2,3 ~/sg-venv/bin/python live_ids.py --model someguard_bench.tflite --preproc preproc.json
"""
import argparse
import collections
import csv
import json
import os
import signal
import socket
import struct
import time

import numpy as np

ETH_P_ALL, SOL_PACKET, PACKET_ADD_MEMBERSHIP, PACKET_MR_PROMISC, PACKET_OUTGOING = 3, 263, 1, 1, 4
SEVERITY = {"ErrorOnEvent": ("info", "warning"), "ErrorOnError": ("info", "warning"),
            "MissingRequest": ("warning", "critical"), "MissingResponse": ("warning", "critical")}


def load_interpreter(path, threads):
    try:
        from ai_edge_litert.interpreter import Interpreter
    except ImportError:
        try:
            from tflite_runtime.interpreter import Interpreter
        except ImportError:
            import tensorflow as tf
            Interpreter = tf.lite.Interpreter
    it = Interpreter(model_path=path, num_threads=threads)
    it.allocate_tensors()
    return it, it.get_input_details()[0]["index"], it.get_output_details()[0]["index"]


def open_socket(iface):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.ntohs(ETH_P_ALL))
    s.bind((iface, 0))
    mreq = struct.pack("iHH8s", socket.if_nametoindex(iface), PACKET_MR_PROMISC, 0, b"\x00" * 8)
    s.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, mreq)      # promiscuous while the socket is open
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
    return s


def _stop(*_):
    """SIGINT/SIGTERM -> clean shutdown, also when started in the background or by systemd."""
    raise KeyboardInterrupt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--model", required=True)
    ap.add_argument("--preproc", required=True)
    ap.add_argument("--iface", default="br0")
    ap.add_argument("--alert-host", default="192.168.20.10")
    ap.add_argument("--alert-port", type=int, default=5100)
    ap.add_argument("--threshold", type=float, default=0.5, help="min class probability to alert")
    ap.add_argument("--escalate", type=int, default=3, help="consecutive windows before escalation")
    ap.add_argument("--alert-interval", type=float, default=1.0, help="min seconds between alerts of one class")
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--logdir", default=os.path.expanduser("~" + os.environ.get("SUDO_USER", "")) + "/someguard_logs")
    a = ap.parse_args()
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)

    pp = json.load(open(a.preproc))
    classes, seq_len, stride, nb = pp["classes"], pp["seq_len"], pp["stride"], pp["n_bytes"]
    lo, hi = np.asarray(pp["lo"], np.float32), np.asarray(pp["hi"], np.float32)
    rng_ = np.where(hi > lo, hi - lo, 1.0).astype(np.float32)
    mask = np.asarray(pp["mask"], np.int64)
    sd_port, (p_lo, p_hi), include_sd = pp["sd_port"], pp["service_ports"], pp["include_sd"]

    interp, i_in, i_out = load_interpreter(a.model, a.threads)
    sock = open_socket(a.iface)
    out = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    os.makedirs(a.logdir, exist_ok=True)
    stamp = time.strftime("%Y%m%d_%H%M%S")
    alert_log = open(os.path.join(a.logdir, f"alerts_{stamp}.jsonl"), "a", buffering=1)
    lat_f = open(os.path.join(a.logdir, f"latency_{stamp}.csv"), "w", newline="")
    lat = csv.writer(lat_f)
    lat.writerow(["t", "infer_ms", "detect_ms", "class", "prob"])

    buf = collections.deque(maxlen=seq_len)
    win = np.zeros((1, seq_len, nb), np.float32)
    n_pkt = n_win = 0
    consec = collections.Counter()
    last_alert = {}
    infer_hist = collections.deque(maxlen=2000)
    t_report = time.time()
    print(f"SOMEGuard live on {a.iface}: window {seq_len}, stride {stride}, classes {classes}", flush=True)

    try:
        while True:
            frame, addr = sock.recvfrom(2048)
            t_rx = time.time()
            if addr[2] == PACKET_OUTGOING or len(frame) < nb:
                continue
            if frame[12:14] != b"\x08\x00" or frame[14] != 0x45 or frame[23] != 17 or frame[54] != 1:
                continue
            sport, dport = struct.unpack(">HH", frame[34:38])
            is_sd = sport == sd_port or dport == sd_port
            if is_sd and not include_sd:
                continue
            if not is_sd and not (p_lo <= sport <= p_hi or p_lo <= dport <= p_hi):
                continue
            x = (np.frombuffer(frame[:nb], np.uint8).astype(np.float32) - lo) / rng_
            np.clip(x, 0, 1, out=x)
            x[mask] = 0.0
            buf.append(x)
            n_pkt += 1
            if len(buf) < seq_len or n_pkt % stride:
                continue

            win[0] = np.asarray(buf)
            t0 = time.perf_counter()
            interp.set_tensor(i_in, win)
            interp.invoke()
            p = interp.get_tensor(i_out)[0]
            infer_ms = (time.perf_counter() - t0) * 1000
            detect_ms = (time.time() - t_rx) * 1000
            n_win += 1
            infer_hist.append(infer_ms)
            c = int(p.argmax())
            lat.writerow([f"{t_rx:.6f}", f"{infer_ms:.3f}", f"{detect_ms:.3f}", classes[c], f"{p[c]:.4f}"])

            for k in list(consec):
                if k != c:
                    consec[k] = 0
            if c != 0 and p[c] >= a.threshold:
                name = classes[c]
                consec[name] += 1
                level = SEVERITY.get(name, ("warning", "critical"))[1 if consec[name] >= a.escalate else 0]
                prev = last_alert.get(name)
                if prev is None or t_rx - prev[0] >= a.alert_interval or prev[1] != level:
                    last_alert[name] = (t_rx, level)
                    alert = {"t": round(t_rx, 6), "class": name, "prob": round(float(p[c]), 4), "severity": level,
                             "consecutive_windows": consec[name], "infer_ms": round(infer_ms, 3),
                             "detect_ms": round(detect_ms, 3),
                             "probs": {k: round(float(v), 4) for k, v in zip(classes, p)}}
                    msg = json.dumps(alert)
                    alert_log.write(msg + "\n")
                    out.sendto(msg.encode(), (a.alert_host, a.alert_port))
                    print(f"[{level.upper()}] {name} p={p[c]:.2f} (x{consec[name]})", flush=True)

            if t_rx - t_report >= 10:
                h = np.asarray(infer_hist)
                print(f"{n_pkt} packets, {n_win} windows | inference mean {h.mean():.2f} ms, "
                      f"p99 {np.percentile(h, 99):.2f} ms", flush=True)
                lat_f.flush()
                t_report = t_rx
    except KeyboardInterrupt:
        pass
    finally:
        lat_f.close()
        alert_log.close()
        print(f"stopped: {n_pkt} packets, {n_win} windows", flush=True)


if __name__ == "__main__":
    main()
