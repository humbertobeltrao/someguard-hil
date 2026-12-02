#!/usr/bin/env python3
"""
train_bench.py -- train (or fine-tune) SOMEGuard on bench captures and export it for the Pi.

Same model and windowing as results_v2 (SAID): GRU(128)-GRU(64)-Dense(64), dropout 0.3/0.3/0.2,
windows of 128 packets with stride 5, window label = attack class present in the window (max id),
per-byte MinMax scaling fitted on training packets. The bench adds class 4 MissingResponse.

Splitting: each capture is cut into blocks of --block packets; blocks are assigned train/val/test in a
7:1:2 pattern (shuffled per capture). Windows never cross a block, so overlapping windows never leak
between splits, and every attack phase contributes to all three splits.

Bytes that are per-packet noise or injection artefacts are zeroed by default (--mask ip_misc udp_misc:
IPv4 identification + header checksum, UDP checksum). Use --mask none to keep all 58 bytes, or add
"addr" (MAC/IP/ports) / "someip_only" to test for addressing shortcuts as in someguard_said_masking.py.

Usage (notebook or Colab, TensorFlow 2.16+ / Keras 3):
    python3 train_bench.py --features features/*.npz --out model_bench
    # generalization to unseen sessions: hold out whole captures for testing
    python3 train_bench.py --features features/*.npz --out model_heldout --test-captures s06 n02
    # start from the SAID model (all layers except the output layer):
    python3 train_bench.py --features features/*.npz --out model_ft --init-model someguard_gru.keras
Outputs in --out: someguard_bench.keras, someguard_bench.tflite, preproc.json, metrics.json, confusion.csv
"""
import argparse
import glob
import json
import os

import numpy as np

CLASSES = ["Normal", "ErrorOnEvent", "ErrorOnError", "MissingRequest", "MissingResponse"]
R = lambda a, b: list(range(a, b))
MASKS = {
    "none": [],
    "ip_misc": R(18, 20) + R(24, 26),            # IPv4 identification + header checksum
    "udp_misc": R(40, 42),                       # UDP checksum
    "addr": R(0, 12) + R(26, 38),                # MACs, IPs, ports
    "someip_only": R(0, 42),                     # keep only the 16 SOME/IP header bytes
}


def load(paths):
    caps = []
    for p in sorted(paths):
        d = np.load(p)
        caps.append((os.path.basename(p), d["X"].astype(np.float32), d["y"].astype(np.int64)))
        print(f"{caps[-1][0]}: {len(d['y'])} packets, per class {np.bincount(d['y'], minlength=5).tolist()}")
    return caps


def split_blocks(caps, block, seed, test_captures=()):
    """Block split 7:1:2 inside every capture; captures named in test_captures go entirely to test
    (and the other captures are split 7:1 into train/val)."""
    held_out = bool(test_captures)
    pattern = ["train"] * 7 + ["val"] + ([] if held_out else ["test"] * 2)
    rng = np.random.default_rng(seed)
    out = {s: [] for s in ("train", "val", "test")}
    for name, X, y in caps:
        n_blocks = int(np.ceil(len(y) / block))
        if any(t in name for t in test_captures):
            for b in range(n_blocks):
                out["test"].append((X[b * block:(b + 1) * block], y[b * block:(b + 1) * block]))
            print(f"  {name}: held out -> test")
            continue
        order = [pattern[i % len(pattern)] for i in range(n_blocks)]
        rng.shuffle(order)
        for b, s in enumerate(order):
            out[s].append((X[b * block:(b + 1) * block], y[b * block:(b + 1) * block]))
    return out


def windows(blocks, seq_len, stride):
    """Concatenates blocks; returns packet array, window start offsets and window labels."""
    Xs, starts, labels, off = [], [], [], 0
    for X, y in blocks:
        for s in range(0, len(y) - seq_len + 1, stride):
            starts.append(off + s)
            labels.append(int(y[s:s + seq_len].max()))
        Xs.append(X)
        off += len(y)
    X = np.concatenate(Xs) if Xs else np.zeros((0, 58), np.float32)
    return X, np.asarray(starts, np.int64), np.asarray(labels, np.int64)


def make_ds(X, starts, labels, seq_len, batch, shuffle, seed):
    import keras

    class DS(keras.utils.PyDataset):
        def __init__(self):
            super().__init__()
            self.order = np.arange(len(starts))
            self.rng = np.random.default_rng(seed)
            if shuffle:
                self.rng.shuffle(self.order)

        def __len__(self):
            return int(np.ceil(len(self.order) / batch))

        def __getitem__(self, i):
            idx = self.order[i * batch:(i + 1) * batch]
            st = starts[idx]
            return X[st[:, None] + np.arange(seq_len)], labels[idx]

        def on_epoch_end(self):
            if shuffle:
                self.rng.shuffle(self.order)
    return DS()


def build_someguard(seq_len, n_feat, n_classes, lr=1e-3, unroll=False, batch_size=None):
    import keras
    from keras import layers
    m = keras.Sequential([layers.Input((seq_len, n_feat), batch_size=batch_size),
                          layers.GRU(128, return_sequences=True, unroll=unroll), layers.Dropout(0.3),
                          layers.GRU(64, unroll=unroll), layers.Dropout(0.3),
                          layers.Dense(64, activation="relu"), layers.Dropout(0.2),
                          layers.Dense(n_classes, activation="softmax")])
    m.compile(optimizer=keras.optimizers.Adam(lr), loss="sparse_categorical_crossentropy", metrics=["accuracy"])
    return m


def init_from(model, path):
    """Copies weights from a trained SOMEGuard model; the output layer only if its shape matches."""
    import keras
    src = keras.models.load_model(path)
    s_layers = [l for l in src.layers if l.weights]
    d_layers = [l for l in model.layers if l.weights]
    copied = 0
    for s, d in zip(s_layers, d_layers):
        if all(a.shape == b.shape for a, b in zip(s.get_weights(), d.get_weights())):
            d.set_weights(s.get_weights())
            copied += 1
    print(f"init: copied weights of {copied}/{len(d_layers)} layers from {path}")


def evaluate(y, p):
    from sklearn.metrics import confusion_matrix, f1_score, recall_score, precision_score
    yp = p.argmax(1)
    labels = list(range(len(CLASSES)))
    yb = (y != 0)
    r = {"windows": int(len(y)),
         "accuracy": float((yp == y).mean()),
         "macro_F1": float(f1_score(y, yp, labels=[c for c in labels if (y == c).any()], average="macro",
                                    zero_division=0)),
         "detection_rate": float(((yp != 0) & yb).sum() / max(1, yb.sum())),
         "false_alarm_rate": float(((yp != 0) & ~yb).sum() / max(1, (~yb).sum()))}
    rec = recall_score(y, yp, labels=labels, average=None, zero_division=0)
    pre = precision_score(y, yp, labels=labels, average=None, zero_division=0)
    for i, c in enumerate(CLASSES):
        r[f"recall_{c}"], r[f"precision_{c}"], r[f"support_{c}"] = float(rec[i]), float(pre[i]), int((y == i).sum())
    return r, confusion_matrix(y, yp, labels=labels)


def export_tflite(model, seq_len, n_feat, n_classes, out_path, X_check):
    """TFLite with unrolled GRUs and batch 1: only builtin ops, runs on ai-edge-litert / tflite-runtime."""
    import tensorflow as tf
    m1 = build_someguard(seq_len, n_feat, n_classes, unroll=True, batch_size=1)
    m1.set_weights(model.get_weights())
    tmp = out_path + "_savedmodel"
    m1.export(tmp, verbose=False)
    conv = tf.lite.TFLiteConverter.from_saved_model(tmp)
    conv.optimizations = [tf.lite.Optimize.DEFAULT]          # dynamic-range weight quantization
    open(out_path, "wb").write(conv.convert())
    interp = tf.lite.Interpreter(model_path=out_path)
    interp.allocate_tensors()
    i_in, i_out = interp.get_input_details()[0]["index"], interp.get_output_details()[0]["index"]
    agree, maxdiff = 0, 0.0
    for x in X_check:
        interp.set_tensor(i_in, x[None].astype(np.float32))
        interp.invoke()
        pt = interp.get_tensor(i_out)[0]
        pk = model.predict(x[None], verbose=0)[0]
        agree += int(pt.argmax() == pk.argmax())
        maxdiff = max(maxdiff, float(np.abs(pt - pk).max()))
    print(f"TFLite check on {len(X_check)} windows: same class {agree}/{len(X_check)}, max |dp| = {maxdiff:.4f}")
    return {"tflite_agreement": agree / max(1, len(X_check)), "tflite_max_abs_diff": maxdiff}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--features", nargs="+", required=True, help="npz files from pcap_to_features.py")
    ap.add_argument("--out", default="model_bench")
    ap.add_argument("--mask", nargs="+", default=["ip_misc", "udp_misc"], choices=list(MASKS))
    ap.add_argument("--seq-len", type=int, default=128)
    ap.add_argument("--stride", type=int, default=5)
    ap.add_argument("--block", type=int, default=3000)
    ap.add_argument("--epochs", type=int, default=50)
    ap.add_argument("--batch", type=int, default=100)
    ap.add_argument("--lr", type=float, default=1e-3)
    ap.add_argument("--patience", type=int, default=6)
    ap.add_argument("--seed", type=int, default=42)
    ap.add_argument("--init-model", default=None, help="e.g. results_v2 someguard_gru.keras (SAID)")
    ap.add_argument("--include-sd", type=int, default=1, help="1 if Service Discovery packets are in the features")
    ap.add_argument("--test-captures", nargs="*", default=[],
                    help="hold out whole sessions for testing, e.g. --test-captures s06 n02")
    a = ap.parse_args()
    os.makedirs(a.out, exist_ok=True)

    import keras
    keras.utils.set_random_seed(a.seed)
    paths = [p for g in a.features for p in glob.glob(g)]
    caps = load(paths)
    mask = sorted(set(i for m in a.mask for i in MASKS[m]))

    sp = split_blocks(caps, a.block, a.seed, a.test_captures)
    data = {s: windows(b, a.seq_len, a.stride) for s, b in sp.items()}
    lo = data["train"][0].min(0)
    hi = data["train"][0].max(0)
    lo[mask], hi[mask] = 0.0, 0.0
    rng_ = np.where(hi > lo, hi - lo, 1.0)
    for s in data:
        X, st, lab = data[s]
        X = np.clip((X - lo) / rng_, 0, 1).astype(np.float32)
        X[:, mask] = 0.0
        data[s] = (X, st, lab)
        print(f"{s}: {len(lab)} windows, per class {np.bincount(lab, minlength=5).tolist()}")

    n_classes = len(CLASSES)
    counts = np.bincount(data["train"][2], minlength=n_classes)
    cw = {i: float(counts.sum() / (n_classes * counts[i])) for i in range(n_classes) if counts[i] > 0}
    model = build_someguard(a.seq_len, 58, n_classes, a.lr)
    if a.init_model:
        init_from(model, a.init_model)
    tr = make_ds(*data["train"], a.seq_len, a.batch, True, a.seed)
    va = make_ds(*data["val"], a.seq_len, 512, False, a.seed)
    te = make_ds(*data["test"], a.seq_len, 512, False, a.seed)
    cb = [keras.callbacks.EarlyStopping(monitor="val_loss", patience=a.patience, restore_best_weights=True)]
    hist = model.fit(tr, validation_data=va, epochs=a.epochs, class_weight=cw, callbacks=cb, verbose=2)

    metrics, cm = evaluate(data["test"][2], model.predict(te, verbose=0))
    metrics.update(epochs_run=len(hist.history["loss"]), mask=a.mask, init_model=a.init_model,
                   test_captures=a.test_captures)
    print(json.dumps({k: (round(v, 4) if isinstance(v, float) else v) for k, v in metrics.items()}, indent=1))
    np.savetxt(os.path.join(a.out, "confusion.csv"), cm, fmt="%d", delimiter=",",
               header=",".join(CLASSES), comments="")

    model.save(os.path.join(a.out, "someguard_bench.keras"))
    Xt, st, _ = data["test"]
    pick = st[np.linspace(0, len(st) - 1, min(64, len(st))).astype(int)]
    X_check = Xt[pick[:, None] + np.arange(a.seq_len)]
    metrics.update(export_tflite(model, a.seq_len, 58, n_classes, os.path.join(a.out, "someguard_bench.tflite"),
                                 X_check))
    json.dump(metrics, open(os.path.join(a.out, "metrics.json"), "w"), indent=2)
    json.dump({"classes": CLASSES, "seq_len": a.seq_len, "stride": a.stride, "n_bytes": 58,
               "lo": lo.tolist(), "hi": hi.tolist(), "mask": mask, "include_sd": bool(a.include_sd),
               "sd_port": 30490, "service_ports": [30500, 30599]},
              open(os.path.join(a.out, "preproc.json"), "w"), indent=1)
    print(f"saved model, TFLite and preproc.json in {a.out}/")


if __name__ == "__main__":
    main()
