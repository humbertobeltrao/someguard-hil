#!/usr/bin/env bash
# run_session.sh -- notebook: runs one scripted attack schedule against the bench, so every session is
# reproducible. Start the capture on the SOMEGuard Pi and the two ECU apps first.
#
#   IFACE=enx00e04c680001 ECUB_SSH=ecub@ecu-b.local ./run_session.sh
#
# Missing Response is switched on/off on ECU B over SSH (Wi-Fi), so set up an SSH key for ECU B first:
#   ssh-keygen -t ed25519 (once) ; ssh-copy-id ecub@ecu-b.local
set -euo pipefail
IFACE="${IFACE:?set IFACE to the notebook USB Ethernet interface, see: ip -br link}"
ECUB_SSH="${ECUB_SSH:?set ECUB_SSH, e.g. ecub@ecu-b.local}"
NORMAL="${NORMAL:-120}"      # seconds of normal traffic between phases
PHASE="${PHASE:-120}"        # seconds per attack phase
HERE="$(cd "$(dirname "$0")" && pwd)"
ATK="sudo python3 $HERE/attacker.py --iface $IFACE --duration $PHASE"

say() { echo "$(date +%H:%M:%S)  $*"; }
say "normal traffic ${NORMAL}s";                         sleep "$NORMAL"
say "Error on Event";   $ATK --attack error_on_event --prob 0.3;            sleep "$NORMAL"
say "Error on Error";   $ATK --attack error_on_error --prob 1.0 --repeat 2; sleep "$NORMAL"
say "Missing Request";  $ATK --attack missing_request --rate 2;             sleep "$NORMAL"
say "Missing Response"; ssh "$ECUB_SSH" 'echo 0.3 > /tmp/someguard_drop'
sleep "$PHASE";         ssh "$ECUB_SSH" 'rm -f /tmp/someguard_drop'
say "normal traffic ${NORMAL}s (tail)";                  sleep "$NORMAL"
say "session done -- stop the capture on the SOMEGuard Pi (Ctrl+C)"
