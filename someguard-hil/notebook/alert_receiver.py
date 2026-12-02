#!/usr/bin/env python3
"""
alert_receiver.py -- back end on the notebook: receives SOMEGuard alerts (UDP JSON) and logs them.

    python3 alert_receiver.py            # listens on 0.0.0.0:5100, appends to ~/someguard_logs/alerts_received.jsonl
"""
import argparse
import json
import os
import signal
import socket
import time

COLORS = {"info": "\033[36m", "warning": "\033[33m", "critical": "\033[31m"}


def _stop(*_):
    """SIGINT/SIGTERM -> clean shutdown, also when started in the background or by systemd."""
    raise KeyboardInterrupt


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=5100)
    ap.add_argument("--log", default=os.path.expanduser("~/someguard_logs/alerts_received.jsonl"))
    a = ap.parse_args()
    signal.signal(signal.SIGINT, _stop)
    signal.signal(signal.SIGTERM, _stop)
    os.makedirs(os.path.dirname(a.log), exist_ok=True)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", a.port))
    print(f"waiting for SOMEGuard alerts on UDP {a.port} ...", flush=True)
    with open(a.log, "a", buffering=1) as f:
        try:
            while True:
                data, _ = s.recvfrom(65535)
                try:
                    al = json.loads(data)
                except ValueError:
                    continue
                al["rx_t"] = round(time.time(), 6)
                f.write(json.dumps(al) + "\n")
                col = COLORS.get(al.get("severity"), "")
                print(f"{col}{time.strftime('%H:%M:%S', time.localtime(al['t']))} [{al['severity'].upper():8}] "
                      f"{al['class']:16} p={al['prob']:.2f}  windows={al['consecutive_windows']}  "
                      f"infer={al['infer_ms']:.1f} ms\033[0m", flush=True)
        except KeyboardInterrupt:
            print("receiver stopped", flush=True)


if __name__ == "__main__":
    main()
