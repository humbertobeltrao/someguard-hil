#!/usr/bin/env bash
# attacker_tap.sh -- run on the SOMEGuard Pi.
# Mirrors every frame ECU A and ECU B transmit to the notebook port (eth0), so the external attacker on
# the notebook can observe ECU A <-> ECU B traffic (threat model: the adversary sees the backbone).
# The mirror bypasses the bridge, so SOMEGuard's capture on br0 is NOT duplicated.
# Keep it ON for every session (normal and attack), so traffic conditions are identical.
#
#   sudo ./attacker_tap.sh on | off | status
set -euo pipefail
OUT_DEV="${OUT_DEV:-eth0}"
PORTS=(ecua ecub)

on() {
  for dev in "${PORTS[@]}"; do
    tc qdisc del dev "$dev" ingress 2>/dev/null || true
    tc qdisc add dev "$dev" ingress
    if ! tc filter add dev "$dev" parent ffff: matchall action mirred egress mirror dev "$OUT_DEV" 2>/dev/null; then
      # older kernels without cls_matchall
      tc filter add dev "$dev" parent ffff: protocol all u32 match u8 0 0 action mirred egress mirror dev "$OUT_DEV"
    fi
  done
  echo "tap ON: ${PORTS[*]} -> $OUT_DEV"
}

off() {
  for dev in "${PORTS[@]}"; do tc qdisc del dev "$dev" ingress 2>/dev/null || true; done
  echo "tap OFF"
}

status() {
  for dev in "${PORTS[@]}"; do echo "== $dev"; tc filter show dev "$dev" parent ffff: 2>/dev/null || echo "(none)"; done
}

case "${1:-status}" in
  on) on ;;
  off) off ;;
  status) status ;;
  *) echo "usage: sudo $0 on|off|status"; exit 1 ;;
esac
