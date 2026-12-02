#!/usr/bin/env python3
"""
load_gen.py -- SOME/IP traffic load generator for the SOMEGuard throughput / latency validation.

Sends well-formed (benign) SOME/IP-over-UDP frames onto the bench at a controlled packet rate, so that
SOMEGuard on the domain-controller board can be stress-tested: worst-case latency, sustained throughput,
capture drops and CPU/RAM under peak and bursty load. Frames carry an ECU's addressing and valid SOME/IP
headers (service 0x1234, alternating request/response/notification, incrementing session), so they pass
SOMEGuard's filter and are processed exactly like real traffic. They are NOT attacks: this measures the
processing path, not detection.

Raw AF_PACKET sender in pure Python (no scapy) for higher packet rates. Run as root, on the bench
interface of an ECU Pi (e.g. eth0 = the cable to the domain controller) or the notebook.

It sweeps a list of rates, holding each for --phase seconds, and writes loadphases.jsonl
({rate, t0, t1, sent, achieved_pps}) so latency_report.py can attribute each SOMEGuard measurement to the
offered load. Optional periodic bursts test peak micro-bursts within a phase.

Usage (ECU A Pi, bench interface eth0):
    sudo python3 load_gen.py --iface eth0 --rates 100 500 1000 2000 5000 --phase 30
    sudo python3 load_gen.py --iface eth0 --rates 2000 --phase 60 --burst-x 4 --burst-ms 20 --burst-every 2
"""
import argparse
import json
import os
import socket
import struct
import time

SD = 0xFFFF
MT = [0x00, 0x80, 0x02]   # REQUEST, RESPONSE, NOTIFICATION


def ipv4_csum(hdr):
    s = sum(struct.unpack("!10H", hdr))
    s = (s >> 16) + (s & 0xFFFF)
    s += s >> 16
    return (~s) & 0xFFFF


def mac_bytes(s):
    return bytes(int(x, 16) for x in s.split(":"))


def build_frame(src_mac, dst_mac, src_ip, dst_ip, sport, dport, service, method, client, session, mt):
    someip = struct.pack(">HHIHHBBBB", service, method, 8, client, session, 1, 1, mt, 0x00)  # 16 B, no payload
    udp_len = 8 + len(someip)
    udp = struct.pack(">HHHH", sport, dport, udp_len, 0) + someip                              # checksum 0 (valid, IPv4)
    total = 20 + udp_len
    ip_wo = struct.pack(">BBHHHBBH4s4s", 0x45, 0, total, 0, 0x4000, 64, 17, 0,
                        socket.inet_aton(src_ip), socket.inet_aton(dst_ip))
    ip = ip_wo[:10] + struct.pack(">H", ipv4_csum(ip_wo)) + ip_wo[12:]
    return mac_bytes(dst_mac) + mac_bytes(src_mac) + b"\x08\x00" + ip + udp


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", required=True, help="bench interface to send on (e.g. eth0 on an ECU Pi)")
    ap.add_argument("--rates", nargs="+", type=int, default=[100, 500, 1000, 2000, 5000],
                    help="offered packet rates (packets/s) to step through")
    ap.add_argument("--phase", type=float, default=30.0, help="seconds to hold each rate")
    ap.add_argument("--src-ip", default="192.168.20.11")
    ap.add_argument("--dst-ip", default="192.168.20.12")
    ap.add_argument("--src-mac", default=None, help="default: the iface's own MAC")
    ap.add_argument("--dst-mac", default="ff:ff:ff:ff:ff:ff", help="peer MAC (broadcast reaches the bridge+IDS)")
    ap.add_argument("--sport", type=int, default=30501)
    ap.add_argument("--dport", type=int, default=30509)
    ap.add_argument("--service", type=lambda s: int(s, 0), default=0x1234)
    ap.add_argument("--burst-x", type=float, default=1.0, help="burst multiplier on the rate (1 = no bursts)")
    ap.add_argument("--burst-ms", type=float, default=20.0, help="burst duration")
    ap.add_argument("--burst-every", type=float, default=0.0, help="seconds between bursts (0 = off)")
    ap.add_argument("--log", default=os.path.expanduser("~/someguard_logs/loadphases.jsonl"))
    a = ap.parse_args()
    if os.geteuid() != 0:
        raise SystemExit("run as root: sudo python3 load_gen.py ...")

    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((a.iface, 0))
    if a.src_mac is None:
        a.src_mac = ":".join(f"{b:02x}" for b in s.getsockname()[4][:6]) if len(s.getsockname()) > 4 else None
        if not a.src_mac:
            import fcntl
            info = fcntl.ioctl(s.fileno(), 0x8927, struct.pack("256s", a.iface.encode()[:15]))
            a.src_mac = ":".join(f"{b:02x}" for b in info[18:24])
    os.makedirs(os.path.dirname(os.path.abspath(a.log)), exist_ok=True)
    logf = open(a.log, "a", buffering=1)

    # pre-build a small rotation of frames (varying session/method) to resend
    frames = []
    for i in range(1000):
        mt = MT[i % len(MT)]
        method = 0x0001 if mt != 0x02 else 0x8001
        frames.append(build_frame(a.src_mac, a.dst_mac, a.src_ip, a.dst_ip, a.sport, a.dport,
                                  a.service, method, 0x0001, (i % 0xFFFE) + 1, mt))
    fn = len(frames)
    print(f"load_gen on {a.iface} ({a.src_mac}) -> {a.dst_ip}  rates {a.rates} pps, {a.phase}s each")

    fi = 0
    try:
        for rate in a.rates:
            t0 = time.time()
            t_end = t0 + a.phase
            sent = 0
            next_burst = t0 + a.burst_every if a.burst_every else float("inf")
            burst_extra = 0.0            # extra packets owed by the current burst
            # rate-accurate pacing: keep sent close to rate*elapsed; add burst packets on top
            while True:
                now = time.time()
                if now >= t_end:
                    break
                if a.burst_every and now >= next_burst:
                    burst_extra += rate * (a.burst_x - 1.0) * (a.burst_ms / 1000.0)
                    next_burst = now + a.burst_every
                target = rate * (now - t0) + burst_extra
                while sent < target:
                    s.send(frames[fi])
                    fi = (fi + 1) % fn
                    sent += 1
                time.sleep(0.0005)       # 0.5 ms pacing granularity
            t1 = time.time()
            ach = sent / (t1 - t0)
            logf.write(json.dumps({"rate": rate, "t0": round(t0, 6), "t1": round(t1, 6),
                                   "sent": sent, "achieved_pps": round(ach, 1)}) + "\n")
            print(f"  rate {rate:5d} pps -> achieved {ach:8.1f} pps ({sent} frames in {t1 - t0:.1f}s)")
    except KeyboardInterrupt:
        print("interrupted")
    finally:
        logf.close()
        s.close()


if __name__ == "__main__":
    main()
