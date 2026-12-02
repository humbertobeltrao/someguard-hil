#!/usr/bin/env bash
# virtual_bench.sh -- the whole bench on ONE Linux machine (network namespaces + Linux bridge), to test
# code changes without the Pis. Same addresses as the real bench; br0 plays the SOMEGuard Pi.
#
#   sudo BUILD=~/someguard_bench/ecu/build PY=~/sg-venv/bin/python DUR=20 ./virtual_bench.sh
#   sudo ... MODEL=~/model_bench ./virtual_bench.sh      # also runs live_ids.py + alert_receiver.py
#
# Needs: iproute2, tcpdump, util-linux (unshare/nsenter), vsomeip installed, ECU apps built in $BUILD,
# and a Python ($PY) with scapy, numpy and ai-edge-litert. Output in $RUN (default /var/tmp/someguard_vbench).
set -u
SG="$(cd "$(dirname "$0")/.." && pwd)"
B="${BUILD:-$SG/ecu/build}"; C="$SG/ecu/config"; L="${VSOMEIP_LIB:-/usr/local/lib}"
PY="${PY:-python3}"; RUN="${RUN:-/var/tmp/someguard_vbench}"   # not under /tmp: ECU B gets a private /tmp
rm -rf $RUN; mkdir -p $RUN/ecub
for ns in ecua ecub nb; do ip netns del $ns 2>/dev/null; done; ip link del br0 2>/dev/null

ip link add br0 type bridge stp_state 0; ip addr add 192.168.20.1/24 dev br0
for n in ecua:ecua:11 ecub:ecub:12 nb:eth0nb:10; do ns=${n%%:*}; rest=${n#*:}; host=${rest%%:*}; ip=${rest#*:}
  ip netns add $ns; ip link add $host type veth peer name v$ns; ip link set v$ns netns $ns
  ip netns exec $ns ip link set v$ns name eth0; ip netns exec $ns ip addr add 192.168.20.$ip/24 dev eth0
  ip netns exec $ns ip link set eth0 up; ip netns exec $ns ip link set lo up
  ip netns exec $ns ip route add 224.0.0.0/4 dev eth0
  ip link set $host master br0; ip link set $host up
done
ip link set br0 up; sleep 2
OUT_DEV=eth0nb bash $SG/someguard/attacker_tap.sh on

tcpdump -i br0 -nn -s 256 -w $RUN/session1.pcap 'udp and (port 30490 or portrange 30500-30599)' > $RUN/tcpdump.log 2>&1 &
TD=$!; sleep 1
if [ -n "${MODEL:-}" ]; then
  ip netns exec nb env HOME=$RUN $PY $SG/notebook/alert_receiver.py --log $RUN/alerts_received.jsonl > $RUN/receiver.log 2>&1 &
  $PY $SG/someguard/live_ids.py --model $MODEL/someguard_bench.tflite --preproc $MODEL/preproc.json \
      --logdir $RUN/sg_logs > $RUN/live.log 2>&1 &
  sleep 3
fi
ip netns exec ecub unshare -m sh -c "mount -t tmpfs none /tmp && HOME=$RUN/ecub LD_LIBRARY_PATH=$L VSOMEIP_CONFIGURATION=$C/ecu_b.json exec $B/ecu_b_service --period-ms 100" > $RUN/ecub.log 2>&1 &
sleep 2
ip netns exec ecua unshare -m sh -c "mount -t tmpfs none /tmp && LD_LIBRARY_PATH=$L VSOMEIP_CONFIGURATION=$C/ecu_a.json exec $B/ecu_a_client --invalid-rate 0.05" > $RUN/ecua.log 2>&1 &
sleep 20                                                    # normal traffic

for att in error_on_event error_on_error missing_request; do
  ip netns exec nb $PY $SG/notebook/attacker.py --iface eth0 --attack $att --duration ${DUR:-20} --learn 3 \
     --prob $([ $att = error_on_error ] && echo 1.0 || echo 0.5) --rate 3 --log $RUN/attacks.jsonl 2>&1 | grep -E "ATTACK|done|WARN"
  sleep 10
done
BPID=$(pgrep -x ecu_b_service | head -1)
nsenter -t $BPID -m sh -c 'echo 0.3 > /tmp/someguard_drop'; echo "missing_response ON (pid $BPID)"
sleep ${DUR:-20}; nsenter -t $BPID -m sh -c 'rm /tmp/someguard_drop'; echo "missing_response OFF"
sleep 15

grep -E "\[ecu-" $RUN/ecub.log | tail -1; grep -E "\[ecu-" $RUN/ecua.log | tail -1
pkill -INT -x ecu_a_client; sleep 1; pkill -INT -x ecu_b_service; sleep 2; kill -INT $TD; sleep 1
pkill -INT -f live_ids.py; pkill -f alert_receiver.py; sleep 1
echo "exit check: $(pgrep -x ecu_a_client || echo a-stopped) $(pgrep -x ecu_b_service || echo b-stopped)"
wc -l $RUN/attacks.jsonl $RUN/ecub/someguard_logs/missing_response.jsonl
