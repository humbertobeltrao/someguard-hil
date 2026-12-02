#!/usr/bin/env bash
# capture_session.sh -- run on the SOMEGuard Pi. Records one bench session from br0.
#
#   ./capture_session.sh 20261123_s01          -> ~/captures/20261123_s01.pcap   (Ctrl+C to stop)
#
# Classic pcap (not pcapng), snaplen 256 (SOMEGuard needs only the first 58 bytes),
# SOME/IP traffic only: Service Discovery (30490) and service ports 30500-30599.
set -euo pipefail
NAME="${1:?usage: $0 SESSION_NAME}"
mkdir -p "$HOME/captures"
OUT="$HOME/captures/$NAME.pcap"
echo "capturing br0 -> $OUT  (Ctrl+C to stop)"
echo "clock: $(chronyc tracking | grep -E 'System time' || true)"
sudo tcpdump -i br0 -nn -s 256 -w "$OUT" 'udp and (port 30490 or portrange 30500-30599)'
