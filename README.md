# SOMEGuard bench — setup and experiment runbook

A low-cost physical testbed for SOMEGuard that reproduces the paper's deployment (Fig. 4): ECUs exchange
SOME/IP over Ethernet through a domain controller with an integrated switch, and SOMEGuard runs inside that
controller and watches every forwarded frame.

| Machine | Role | Bench address (cable) | Management |
|---|---|---|---|
| Raspberry Pi 5 `someguard` | Domain controller: Linux bridge `br0` (software switch) + SOMEGuard | `br0` 192.168.20.1 | Wi-Fi |
| Raspberry Pi 5 `ecu-a` | ECU A: SOME/IP client | `eth0` 192.168.20.11 | Wi-Fi |
| Raspberry Pi 5 `ecu-b` | ECU B: SOME/IP service (+ compromised mode) | `eth0` 192.168.20.12 | Wi-Fi |
| Notebook (Linux) | CARLA, external attacker, back end (alerts, training) | USB Ethernet 192.168.20.10 | Wi-Fi |

Cables: notebook adapter → SOMEGuard built-in port (`eth0`); ECU A → SOMEGuard USB adapter `ecua`;
ECU B → SOMEGuard USB adapter `ecub`. No switch, hub or port mirroring is needed: every frame between the
three hosts crosses the SOMEGuard Pi's bridge, where it is captured once.

```
someguard_bench/
  ecu/        ecu_b_service.cpp, ecu_a_client.cpp, common.hpp, CMakeLists.txt, config/ecu_{a,b}.json
  notebook/   carla_feeder.py, attacker.py, alert_receiver.py, run_session.sh
  someguard/  capture_session.sh, attacker_tap.sh, pcap_to_features.py, train_bench.py, live_ids.py
  tools/      virtual_bench.sh   (whole bench on one Linux machine, for testing)
```

---

## A. Hardware and network (done 2026-11-21/22)

1. **Pis:** Raspberry Pi OS Lite 64-bit, SSH enabled, Wi-Fi for management, hostnames `someguard`,
   `ecu-a`, `ecu-b` (`hostnamectl set-hostname` + matching `127.0.1.1` line in `/etc/hosts`).
   Packages on all three: `tcpdump ethtool iperf3 chrony` (iperf3: answer *No* to "start as daemon").
2. **USB adapters (SOMEGuard Pi):** both in the blue USB 3 ports, fixed names by MAC in
   `/etc/systemd/network/10-ecua.link` and `10-ecub.link` (`Name=ecua` / `Name=ecub`).
3. **No auto-created wired profiles** (all Pis):
   `printf '[main]\nno-auto-default=*\n' | sudo tee /etc/NetworkManager/conf.d/no-auto-default.conf`
4. **Bridge (SOMEGuard Pi):** `br0` 192.168.20.1/24, STP off, members `eth0`, `ecua`, `ecub`
   (`nmcli con add type bridge ...` / `type bridge-slave ...`). Check: `bridge link` → all `forwarding`.
5. **Static IPs:** ECU A .11, ECU B .12 (profile `bench`, route `224.0.0.0/4` for SOME/IP SD multicast),
   notebook adapter .10. No gateway anywhere (internet stays on Wi-Fi).
6. **Clocks:** chrony server on SOMEGuard (`allow 192.168.20.0/24`, `local stratum 8`), clients
   (`server 192.168.20.1 iburst prefer`) on ECU A, ECU B and the notebook. Check `chronyc sources` → `^*`.
7. **Checks passed:** 1000 Mb/s full duplex on all ports; ~0.2 ms ECU A→B; `tcpdump -i br0` shows each
   frame exactly once.

**If SSH to the ECUs fails after a reboot:** jump through SOMEGuard over the cables:
`ssh -J someguard@someguard.local ecua@192.168.20.11`, then check `nmcli dev status` on the ECU.

---

## B. Software install

**Copy this folder to every machine** (from the notebook):
`scp -r someguard_bench someguard@someguard.local:~/` (same for `ecua@ecu-a.local`, ECU B, and keep a copy on the notebook).

**ECU A and ECU B** (vsomeip already installed in `/usr/local`):
```bash
cd ~/someguard_bench/ecu && mkdir -p build && cd build && cmake .. && make -j4
```

**SOMEGuard Pi:**
```bash
sudo apt install -y python3-venv
python3 -m venv ~/sg-venv && ~/sg-venv/bin/pip install numpy ai-edge-litert
chmod +x ~/someguard_bench/someguard/*.sh
```

**Notebook (Linux):**
```bash
sudo apt install -y python3-scapy tcpdump            # attacker runs as root with system python3
python3 -m venv ~/sg-train && ~/sg-train/bin/pip install numpy scikit-learn tensorflow
pip install carla==<your CARLA server version>      # only for carla_feeder.py (x86-64)
```

---

## C. Recording a session (normal + 4 attacks)

Use a new session name each time, e.g. `20261124_s01`. Keep every terminal open until the end.

| # | Where | Command |
|---|---|---|
| 1 | SOMEGuard | `sudo ~/someguard_bench/someguard/attacker_tap.sh on`  (once per boot; keep ON for *all* sessions) |
| 2 | SOMEGuard | `~/someguard_bench/someguard/capture_session.sh 20261124_s01` |
| 3 | ECU B | `cd ~/someguard_bench/ecu && VSOMEIP_CONFIGURATION=$PWD/config/ecu_b.json ./build/ecu_b_service` |
| 4 | ECU A | `cd ~/someguard_bench/ecu && VSOMEIP_CONFIGURATION=$PWD/config/ecu_a.json ./build/ecu_a_client --invalid-rate 0.1` |
| 5 | Notebook | (optional) CARLA server, then `python3 notebook/carla_feeder.py --targets ecu-a.local ecu-b.local --no-rendering` |
| 6 | Notebook | `IFACE=<adapter> ECUB_SSH=ecub@ecu-b.local ./notebook/run_session.sh` (≈ 18 min schedule) |
| 7 | All | Ctrl+C the capture, then ECU A, ECU B, CARLA feeder |

`run_session.sh` runs: 2 min normal → Error on Event (2 min) → normal → Error on Error → normal →
Missing Request → normal → Missing Response (ECU B drops 30 % of responses) → 2 min normal.
ECU A's `--invalid-rate 0.1` makes ECU B send legitimate errors, which Error on Error needs as triggers.
ECU B prints `(CARLA live)` when the feeder is running, otherwise it uses a synthetic drive cycle.

Manual attacks instead of the script:
```bash
sudo python3 notebook/attacker.py --iface <adapter> --attack error_on_event  --duration 120 --prob 0.3
sudo python3 notebook/attacker.py --iface <adapter> --attack error_on_error  --duration 120 --prob 1 --repeat 2
sudo python3 notebook/attacker.py --iface <adapter> --attack missing_request --duration 120 --rate 2
ssh ecub@ecu-b.local 'echo 0.3 > /tmp/someguard_drop'; sleep 120; ssh ecub@ecu-b.local 'rm /tmp/someguard_drop'
```

**Collect the files on the notebook:**
```bash
mkdir -p data/pcap data/logs
scp someguard@someguard.local:captures/20261124_s01.pcap data/pcap/
scp ecub@ecu-b.local:someguard_logs/missing_response.jsonl data/logs/
cp ~/someguard_logs/attacks.jsonl data/logs/
```
Logs accumulate over sessions; `pcap_to_features.py` only uses the lines inside each pcap's time range.

**How many sessions:** at least 5 attack sessions plus 2 normal-only sessions (skip step 6), varying CARLA
map/seed (`--map Town03 --seed 1`), ECU periods (`--period-ms`) and attack order, so the model sees varied traffic.

---

## D. Features, training, TFLite (notebook or Colab)

```bash
python3 someguard/pcap_to_features.py --pcap data/pcap/*.pcap \
    --logs data/logs/attacks.jsonl data/logs/missing_response.jsonl --out data/features
~/sg-train/bin/python someguard/train_bench.py --features "data/features/*.npz" --out model_bench
```
* Features = SAID format: first 58 bytes of each SOME/IP frame (Ethernet | IPv4 | UDP | SOME/IP header),
  per-byte MinMax (fit on training packets), windows of 128 packets, stride 5, window label = attack in window.
* Classes: Normal, ErrorOnEvent, ErrorOnError, MissingRequest, **MissingResponse** (new: real on the bench).
* Labels are per packet: each injected frame matches one attacker log line (header + nearest time);
  for Missing Response, the request ECU B left unanswered. `pcap_to_features.py` prints matched/unmatched
  counts — unmatched lines mean clock drift (check chrony) or a log line outside that pcap.
* Default masking zeroes IPv4 ID + checksum and UDP checksum (per-packet noise / injection artefacts).
  Shortcut tests: `--mask ip_misc udp_misc addr` and `--mask someip_only` (compare with the default).
* Transfer from SAID: `--init-model results_v2/someguard_gru.keras` (copies all layers whose shapes match).
* Outputs: `someguard_bench.keras`, `someguard_bench.tflite` (unrolled GRUs, batch 1, builtin ops only),
  `preproc.json` (scaler, mask, window), `metrics.json`, `confusion.csv`. The script checks that the TFLite
  model predicts the same class as Keras on 64 test windows.

Copy to the Pi: `scp model_bench/someguard_bench.tflite model_bench/preproc.json someguard@someguard.local:~/model/`

---

## E. Live SOMEGuard on the Pi

| Where | Command |
|---|---|
| Notebook | `python3 notebook/alert_receiver.py` |
| SOMEGuard | `sudo taskset -c 2,3 ~/sg-venv/bin/python ~/someguard_bench/someguard/live_ids.py --model ~/model/someguard_bench.tflite --preproc ~/model/preproc.json` |

Then run a new session (section C). SOMEGuard reads `br0` in promiscuous mode (each frame once, own frames
ignored), applies exactly the training preprocessing from `preproc.json`, classifies every 5th packet's
window, and sends alerts as UDP JSON to the notebook (port 5100):
ErrorOnEvent/ErrorOnError → `info`, MissingRequest/MissingResponse → `warning`; escalated
(`warning`/`critical`) after 3 consecutive attack windows of the same class.

Logs on the Pi (`~/someguard_logs/`): `alerts_<time>.jsonl` and `latency_<time>.csv`
(per window: inference ms, detection ms = last packet received → decision, class, probability).
Cores 0–1 stay free for bridging; report mean and p99 latency from the CSV under attack load.

---

## F. Testing without the Pis

`tools/virtual_bench.sh` builds the same network on one Linux machine (namespaces for ECU A, ECU B and the
notebook, a Linux bridge as SOMEGuard), runs both ECU apps, all four attacks, the capture and optionally the
live IDS:
```bash
sudo BUILD=~/someguard_bench/ecu/build PY=~/sg-train/bin/python DUR=20 ./tools/virtual_bench.sh
sudo BUILD=... PY=... MODEL=~/model_bench ./tools/virtual_bench.sh          # + live_ids and alerts
```
Verified 2026-11-23: all injected frames and dropped requests matched (0 unmatched); live IDS saw exactly the
packets in the capture (no loss, no duplicates); TFLite = Keras class on 64/64 windows; inference about
3 ms per window (mean) on an x86 sandbox CPU — measure the Pi separately.

---

## Notes for the paper

* **Threat model on the bench:** the external attacker sits behind the domain controller's uplink and
  observes ECU traffic through `attacker_tap.sh` (tc mirror of `ecua`/`ecub` to the notebook port), matching
  "a compromised controller observes backbone traffic". Missing Response is produced by a compromised ECU B.
* **Realism of injected frames:** spoofed MAC/IP, real ports, same TTL/DF/TOS and IP-ID pattern as the
  spoofed ECU. Missing-request sessions are just ahead of ECU A's counter (plausible, never requested).
  Error on Error re-sends ECU B's legitimate error (as in Fig. 6): only IP ID and checksums differ from the
  original, which are masked — detection must come from the sequence.
* **SAID-trained model on bench data:** the SAID MinMax scaler (`lo`/`hi`) was not saved in results_v2, so
  zero-shot evaluation needs it recomputed from the SAID training split; addresses on the bench also differ
  from SAID. Fine-tuning (`--init-model`) is the cleaner comparison.
* Report: per-class metrics from `metrics.json`, the masking variants, scratch vs. fine-tuned, and on-device
  latency (mean / p99 from `latency_*.csv`) with traffic rate.
