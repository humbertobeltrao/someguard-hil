#!/usr/bin/env bash
# make_release.sh -- assemble the HIL-SOME/IP release archive from your local working folders.
#
# Run it from Humberto_CN (the folder that holds data/, features/ and someguard_bench/).
# It collects the raw captures, ground-truth logs, per-session features, split config and preproc into
# HIL-SOME-IP/, writes SHA256SUMS, and makes a .tar.gz ready to upload to Zenodo / IEEE DataPort.
#
#   bash someguard_bench/dataset/make_release.sh
#
# Override the source locations with env vars if your layout differs:
#   PCAP_DIR=data/pcap LOGS_DIR=data/logs FEAT_DIR=features bash .../make_release.sh
set -euo pipefail

PCAP_DIR="${PCAP_DIR:-data/pcap}"
LOGS_DIR="${LOGS_DIR:-data/logs}"
FEAT_DIR="${FEAT_DIR:-features}"
HERE="$(cd "$(dirname "$0")" && pwd)"
OUT="${OUT:-HIL-SOME-IP}"

for d in "$PCAP_DIR" "$FEAT_DIR"; do
  [ -d "$d" ] || { echo "missing source dir: $d (set PCAP_DIR/FEAT_DIR)"; exit 1; }
done

rm -rf "$OUT"
mkdir -p "$OUT/pcap" "$OUT/logs" "$OUT/features" "$OUT/splits"

cp "$PCAP_DIR"/*.pcap                         "$OUT/pcap/"      2>/dev/null || { echo "no pcaps in $PCAP_DIR"; exit 1; }
cp "$LOGS_DIR"/attacks.jsonl                  "$OUT/logs/"      2>/dev/null || echo "note: attacks.jsonl not found"
cp "$LOGS_DIR"/missing_response.jsonl         "$OUT/logs/"      2>/dev/null || echo "note: missing_response.jsonl not found"
cp "$FEAT_DIR"/*.npz                          "$OUT/features/"  2>/dev/null || { echo "no features in $FEAT_DIR"; exit 1; }
cp "$HERE/README.md"                          "$OUT/README.md"
[ -f "$HERE/LICENSE.txt" ] && cp "$HERE/LICENSE.txt" "$OUT/LICENSE.txt" || echo "note: add LICENSE.txt (CC BY 4.0) to $HERE"

# preproc.json from whichever trained model you consider canonical (edit if needed)
for m in model_bench model_heldout; do
  if [ -f "$m/preproc.json" ]; then cp "$m/preproc.json" "$OUT/preproc.json"; break; fi
done

# split configuration (matches train_bench.py / dataset_table.py defaults; edit held_out if you used others)
cat > "$OUT/splits/split_config.json" <<'JSON'
{
  "seq_len": 128,
  "stride": 5,
  "block": 3000,
  "split_ratio": {"train": 0.7, "val": 0.1, "test": 0.2},
  "split_seed": 42,
  "held_out_sessions": ["s06", "n02"],
  "byte_layout": {"ethernet": [0, 14], "ipv4": [14, 34], "udp": [34, 42], "someip": [42, 58]}
}
JSON

( cd "$OUT" && find . -type f ! -name SHA256SUMS -print0 | sort -z | xargs -0 sha256sum > SHA256SUMS )
tar -czf "$OUT.tar.gz" "$OUT"

echo
echo "built $OUT/ and $OUT.tar.gz"
echo "  pcaps:    $(ls "$OUT/pcap" | wc -l)"
echo "  features: $(ls "$OUT/features" | wc -l)"
echo "  size:     $(du -h "$OUT.tar.gz" | cut -f1)"
echo "check SHA256SUMS, fill the <DOI>/<venue> placeholders in README.md, then upload $OUT.tar.gz."
