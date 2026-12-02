# HIL-SOME/IP dataset

A hardware-in-the-loop intrusion-detection dataset for the automotive **SOME/IP** protocol over
Automotive Ethernet. Traffic is generated on a physical testbed by SOME/IP ECUs driven by CARLA
driving scenarios, and carries four protocol-level attacks with per-packet ground-truth labels.

Companion code (testbed, generation, training, evaluation): `https://github.com/humbertobeltrao/someguard-hil`.
Paper: see *Citation* below.

---

## 1. Motivation

Public SOME/IP IDS datasets are produced in simulation or software only. HIL-SOME/IP was collected on a
physical testbed that reproduces an in-vehicle Ethernet segment — SOME/IP ECUs communicating through a
domain controller with an integrated switch — so that intrusion detectors can be evaluated on traffic with
realistic timing and on the hardware where they would run. It is intended for training and evaluating
SOME/IP intrusion detection methods, and for reproducing the hardware evaluation in the companion paper.

## 2. Composition

- **Protocol:** SOME/IP over UDP on Automotive-Ethernet-class links, with SOME/IP Service Discovery.
- **Topology:** two ECUs (a client and a service offering one request/response method and one cyclic
  event) exchanging traffic through a domain-controller node that forwards and exposes every frame.
- **Driving scenarios:** vehicle state (speed, throttle, brake, steering) from the CARLA simulator drives
  the event payloads and the client's request rate, across several towns and seeds.
- **Sessions:** multiple capture sessions — attack sessions (each cycling normal traffic and one attack
  type at a time) and attack-free sessions — recorded under varied maps, seeds and ECU timing.
- **Classes (per packet / per window):**

  | id | class | description |
  |----|-------|-------------|
  | 0 | Normal | legitimate request/response and event traffic (incl. legitimate SOME/IP error responses) |
  | 1 | Error on Event | spurious error injected in reaction to an event notification |
  | 2 | Error on Error | a legitimate error response re-sent/manipulated |
  | 3 | Missing Request | a response injected with no preceding request (response without request) |
  | 4 | Missing Response | a compromised service suppresses its responses (request without response) |

- **Size (windows of 128 packets, stride 5):** 53,104 windows total. Distribution (mixed split,
  training+validation combined):

  | Class | Train/Val | Test |
  |---|---|---|
  | Normal | 30,501 | 4,720 |
  | Error on Event | 3,800 | 957 |
  | Error on Error | 3,506 | 750 |
  | Missing Request | 3,902 | 746 |
  | Missing Response | 3,468 | 754 |
  | **Total** | **45,177** | **7,927** |

  (Under the held-out-session split: 42,568 train/val and 10,536 test windows, the test set being whole
  sessions unseen in training.)

## 3. Collection process

Traffic is captured on the domain controller's bridge interface in promiscuous mode, so each forwarded
frame is recorded exactly once. The ECUs run the `vsomeip` SOME/IP stack. Benign traffic follows the CARLA
scenario; attacks are generated on the wire:

- **Error on Event / Error on Error / Missing Request** are injected by an attacker connected to the
  backbone, crafting SOME/IP frames with the impersonated ECU's addressing and network-layer fields.
- **Missing Response** is produced by a compromised service node that selectively drops its own responses.

All machines are time-synchronized to sub-millisecond offset. Each attack action is written to a
timestamped ground-truth log at the moment it is produced.

**SOME/IP identifiers** (for parsing): service `0x1234`, instance `0x5678`, method `0x0001`
(request/response), event `0x8001` (notification), eventgroup `0x0001`, Service Discovery on UDP `30490`
(multicast `224.244.224.245`), service traffic on UDP `30500–30599`.

## 4. Preprocessing and labeling

Each SOME/IP packet is represented by the **first 58 bytes of the frame** — the exact byte layout used by
prior SOME/IP IDS work — covering the headers only (no payload):

```
bytes  0–13  Ethernet (dst MAC, src MAC, EtherType)
bytes 14–33  IPv4 header
bytes 34–41  UDP header
bytes 42–57  SOME/IP header (service, method, length, client, session,
             protocol version, interface version, message type, return code)
```

Packets are grouped into sliding **windows of 128 packets with stride 5**; a window's label is the attack
class present in it (0 if none). Packet labels are assigned by matching each ground-truth log entry to its
captured packet (header fields + nearest timestamp); Missing-Response packets are the requests the service
left unanswered. Features for model input are per-byte min-max scaled (statistics fit on the training
split only). The release ships both the **raw captures** (so you can re-label or re-window) and the
**derived per-packet features** (for convenience).

## 5. Files

```
HIL-SOME-IP/
  README.md                 this datasheet
  LICENSE.txt               dataset license (CC BY 4.0)
  SHA256SUMS                checksums of every file below
  pcap/                     raw captures, one per session (sXX attack, nXX attack-free)
  logs/
    attacks.jsonl           ground truth for injected attacks (one JSON object per injected frame)
    missing_response.jsonl  ground truth for suppressed responses
  features/                 per-session NumPy archives (.npz)
  splits/
    split_config.json       window length, stride, block size, seed, and the held-out session names
  preproc.json              byte layout, scaler min/max, masked bytes, window settings
```

**`features/<session>.npz`** fields:
- `X` — `uint8 (N, 58)`, the per-packet header bytes
- `y` — `int8 (N,)`, packet class id (0–4)
- `t` — `float64 (N,)`, capture timestamp (Unix seconds)
- plus decoded header columns (`service`, `method`, `client`, `session`, `msg_type`, `src_ip`, …)

**`logs/*.jsonl`** fields (per line): `t`, `attack`, and the SOME/IP/addressing fields identifying the
frame (`src_ip`, `dst_ip`, `sport`, `dport`, `service`, `method`, `client`, `session`, `msg_type`).

## 6. Recommended use and splits

Two evaluation protocols are provided; use the one matching your claim:
- **Mixed split** — disjoint 3,000-packet blocks of every session partitioned 70/10/20 (no window crosses
  a boundary). Measures in-distribution detection.
- **Held-out sessions** — whole sessions withheld for testing. Measures generalization to unseen sessions;
  recommended as the primary protocol.

`split_config.json` records the exact block size, stride, seed and held-out session names so results are
reproducible. The companion repo's `someguard/pcap_to_features.py`, `train_bench.py` and `dataset_table.py`
regenerate features, models and the distribution table.

## 7. Quick load (Python, NumPy only)

```python
import glob, numpy as np
CLASSES = ["Normal", "ErrorOnEvent", "ErrorOnError", "MissingRequest", "MissingResponse"]
X, y = [], []
for f in sorted(glob.glob("features/*.npz")):
    d = np.load(f)
    X.append(d["X"]); y.append(d["y"])
X, y = np.concatenate(X), np.concatenate(y)
print(X.shape, {c: int((y == i).sum()) for i, c in enumerate(CLASSES)})
```

See `load_example.py` for windowing and the train/val/test split.

## 8. Limitations

The testbed exercises a single service between two ECUs; a production vehicle hosts many interacting
services across domains, so traffic here is more regular than in-vehicle traffic at scale. Absolute
detection scores are therefore high for capable models; the dataset is best used to study relative method
performance, generalization across sessions, and on-device behavior, rather than as a difficulty benchmark.
Captured on in-vehicle-class hardware (not an automotive-grade ECU).

## 9. Distribution and license

Released under **Creative Commons Attribution 4.0 International (CC BY 4.0)** — free to use and adapt with
attribution. See `LICENSE.txt`. The attack captures are for research on your own systems.
Archived on Zenodo: https://doi.org/10.5281/zenodo.24754084 (DOI `10.5281/zenodo.24754084`).

## 10. Citation

```
H. B. Cunha-Junior, A. G. Silva-Filho, P. Freitas de Araujo-Filho, D. R. Campelo,
"SOMEGuard: A GRU-Based Intrusion Detection Model for SOME/IP," <venue>, <year>.
Dataset: HIL-SOME/IP, Zenodo, DOI 10.5281/zenodo.24754084.
```

## 11. Maintenance

Maintained by the authors. Issues and questions via the companion repository:
`https://github.com/humbertobeltrao/someguard-hil`. Versioned; this is v1.0.
