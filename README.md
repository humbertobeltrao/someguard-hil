# SOMEGuard-HIL

Hardware-in-the-loop (HIL) testbed and evaluation for **SOMEGuard**, a GRU-based intrusion
detection system for the automotive **SOME/IP** protocol over Automotive Ethernet.

This repository reproduces the paper's deployment architecture on commodity hardware: SOME/IP
ECUs talk through a domain controller that integrates an Ethernet switch, and SOMEGuard runs
inside that controller and inspects every forwarded frame. It provides everything needed to
generate scenario-driven SOME/IP traffic, inject the four protocol-level attacks, train and
export the detector, run it live on an embedded board, and measure detection quality,
throughput and worst-case latency on-device.

> Research code for evaluating a network IDS on a self-contained lab testbed. The attack tools
> are for use **only on your own isolated bench**. Do not use them on any network or vehicle you
> do not own and control.

## Demo
![SOMEGuard detecting attacks live on the testbed](assets/demo.gif)


## What's here

- **ECU emulators** (`ecu/`) — C++ `vsomeip` client and service with a cyclic event, legitimate
  SOME/IP error responses, and a compromised mode that suppresses responses (Missing Response).
- **Traffic + attacks** (`notebook/`) — a CARLA driving-scenario feeder, a Scapy attacker for
  Error-on-Event / Error-on-Error / Missing-Request, a configurable load generator, a live alert
  receiver and a browser dashboard.
- **Detector pipeline** (`someguard/`) — pcap → 58-byte features, training + TFLite export,
  live on-device inference with per-window latency and capture-drop logging, baseline comparison,
  throughput/latency reporting, and the dataset distribution table.
- **Virtual bench** (`tools/virtual_bench.sh`) — the whole setup on one Linux machine (network
  namespaces + a Linux bridge), to try everything without the hardware.
- **Paper results** (`bench_results.tex`) — the hardware-evaluation section with all tables.

## Testbed at a glance

```
 CARLA (laptop) --Wi-Fi--> ECU A Pi  --cable--\
                            ECU B Pi  --cable---> SOMEGuard Pi  --cable--> laptop
                                                  (Linux bridge = switch,   (CARLA, attacker,
                                                   + SOMEGuard on br0)        back-end logger)
```

A Raspberry Pi 5 acts as the domain controller: a Linux software bridge forwards traffic between
the ECUs and the backbone, and SOMEGuard captures it on the bridge in promiscuous mode. See
[`docs/RUNBOOK.md`](docs/RUNBOOK.md) for wiring, addresses and the full procedure.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)"  srcset="assets/testbed-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="assets/testbed-light.png">
    <img alt="SOMEGuard HIL testbed" src="assets/testbed-light.png" width="700">
  </picture>
</p>

## Repository layout

```
ecu/         vsomeip ECU service + client (C++, CMake) and their JSON configs
notebook/    carla_feeder.py, attacker.py, load_gen.py, alert_receiver.py, alert_dashboard.py, run_session.sh
someguard/   pcap_to_features.py, train_bench.py, baselines_bench.py, live_ids.py,
             latency_report.py, dataset_table.py, capture_session.sh, attacker_tap.sh
tools/       virtual_bench.sh
docs/        RUNBOOK.md   (step-by-step build + experiment guide)
bench_results.tex          (paper section with all result tables)
```

## Quick start (no hardware)

Try the whole pipeline on one Linux machine:

```bash
# deps: iproute2, tcpdump, util-linux, a C++ toolchain + vsomeip, and a Python with the packages below
python3 -m venv .venv && . .venv/bin/activate && pip install -r requirements.txt
(cd ecu && mkdir -p build && cd build && cmake .. && make -j4)
sudo BUILD=$PWD/ecu/build PY=$PWD/.venv/bin/python DUR=20 ./tools/virtual_bench.sh
```

This brings up three namespaced hosts and a bridge, runs the ECUs, injects all four attacks, and
captures them — exactly as on the physical bench. For the real testbed, follow
[`docs/RUNBOOK.md`](docs/RUNBOOK.md).

## Results summary

On the physical testbed (Raspberry Pi 5 domain controller), on the **HIL-SOME/IP** dataset
(53,104 windows of 128 packets):

| | Macro F1 | False-alarm rate | On-device latency (worst case) |
|---|---|---|---|
| Mixed split | 0.999 | 0.000 | — |
| Held-out sessions | 0.999 | 0.000 | — |
| Inference / end-to-end | — | — | 4.10 ms / 4.42 ms |

SOMEGuard sustains ≈1,000 pkt/s with zero capture drops; detection generalizes to entirely
unseen sessions; and it is more accurate and faster than the RNN/LSTM/transformer baselines
trained under identical conditions. Full tables in `bench_results.tex`.

## Dataset — HIL-SOME/IP

The captures and labels used here form the **HIL-SOME/IP** dataset (Automotive Ethernet SOME/IP
traffic from CARLA driving scenarios, with the four protocol-level attacks, per-packet labels).
Raw pcaps, features and trained models are **not** in this repository (size); they are released
separately — see *Data availability* below. Regenerate features from pcaps with
`someguard/pcap_to_features.py` and the distribution table with `someguard/dataset_table.py`.

**Data availability:** the HIL-SOME/IP dataset is archived on Zenodo:
[https://doi.org/10.5281/zenodo.24754084](https://doi.org/10.5281/zenodo.24754084)
(DOI `10.5281/zenodo.24754084`, CC BY 4.0).

## Requirements

- **Training / analysis** (laptop or Colab): see `requirements.txt` (NumPy, TensorFlow,
  scikit-learn, pandas).
- **Attacker / load generator** (laptop, Linux, root): `python3-scapy` (attacker) — the load
  generator uses only the standard library.
- **On the Pi**: `python3 -m venv && pip install numpy ai-edge-litert` for `live_ids.py`.
- **ECUs**: a C++17 toolchain, CMake, and [vsomeip](https://github.com/COVESA/vsomeip) (Boost).
- **Simulator** (optional): [CARLA](https://carla.org) 0.9.x and its Python client.

## Citation

If you use this testbed or the HIL-SOME/IP dataset, please cite the paper (see `CITATION.cff`):

```
H. B. Cunha-Junior, A. G. Silva-Filho, P. Freitas de Araujo-Filho, D. R. Campelo,
"SOMEGuard: A GRU-Based Intrusion Detection Model for SOME/IP," <venue>, <year>.
```

Dataset: HIL-SOME/IP, Zenodo, DOI [10.5281/zenodo.24754084](https://doi.org/10.5281/zenodo.24754084).

## License

Code is released under the MIT License (`LICENSE`). If the dataset is released separately, it
may carry its own license (e.g. CC BY 4.0) — see the dataset record.

## Acknowledgements

Built on [vsomeip](https://github.com/COVESA/vsomeip) (COVESA) and the
[CARLA](https://carla.org) simulator from the [YES, CARLA CAN](https://github.com/luigiluz/yes-carla-can) repo.
