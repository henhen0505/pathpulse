#!/usr/bin/env bash
#
# Fault lab: a process named "checkout" calls two local HTTP services,
# inventory and payments, each in its own network namespace behind its own
# veth link. After a healthy baseline, tc netem degrades only the payments
# link; then the fault is removed. With the agent running, `pathpulse top`
# should single out checkout -> payments during the fault and show both
# edges healthy before and after it.
#
# Usage:
#   sudo ./scripts/fault-lab.sh [--fault loss|delay] [--seconds N]
#   sudo ./scripts/fault-lab.sh --cleanup
#
# --fault loss   drop 30% of packets to payments (default): retransmits and
#                slower connects, so payments ranks first in `top`
# --fault delay  add 150ms to packets to payments: no failures, so `top`
#                ranks by attempts and the signal is the MEAN CONNECT column
# --seconds N    length of the fault phase (default 60); the baseline and
#                recovery phases are 15s each
# --cleanup      remove what an interrupted run left behind
#
# Needs root, iproute2 (ip, tc), python3 and the sch_netem kernel module.
# Everything it creates is removed when it exits, including on Ctrl-C.

set -euo pipefail

FAULT=loss
FAULT_SECONDS=60
PHASE_SECONDS=15
LOSS="30%"
DELAY="150ms"

INV_NS=pplab-inventory
PAY_NS=pplab-payments
INV_HOST=pplab-inv0
INV_PEER=pplab-inv1
PAY_HOST=pplab-pay0
PAY_PEER=pplab-pay1
INV_NET=10.203.1
PAY_NET=10.203.2
INV_PORT=8080
PAY_PORT=8443
SOCKET=/run/pathpulse/pathpulse.sock

WORKDIR=""

usage() {
    sed -n '/^# Usage:/,/^# Everything/p' "$0" | sed 's/^# \{0,1\}//'
}

die() {
    echo "fault-lab: $*" >&2
    exit 1
}

teardown() {
    local ns
    for ns in "$INV_NS" "$PAY_NS"; do
        if ip netns list 2>/dev/null | grep -qw "$ns"; then
            # Servers inside the namespace would keep it alive after `del`.
            ip netns pids "$ns" 2>/dev/null | xargs -r kill 2>/dev/null || true
            ip netns del "$ns" 2>/dev/null || true
        fi
    done
    # Deleting a namespace removes the peer end; this catches a host end
    # left over from a run that failed between creating and moving it.
    ip link del "$INV_HOST" 2>/dev/null || true
    ip link del "$PAY_HOST" 2>/dev/null || true
}

on_exit() {
    if [ -n "${CLIENT_PID:-}" ]; then
        kill "$CLIENT_PID" 2>/dev/null || true
        wait "$CLIENT_PID" 2>/dev/null || true
    fi
    teardown
    if [ -n "$WORKDIR" ]; then
        rm -rf "$WORKDIR"
    fi
}

# link NS HOST_IF PEER_IF NET: a /30 between the root namespace (NET.1) and
# a new namespace (NET.2).
link() {
    local ns=$1 host_if=$2 peer_if=$3 net=$4
    ip netns add "$ns"
    ip link add "$host_if" type veth peer name "$peer_if"
    ip link set "$peer_if" netns "$ns"
    ip addr add "$net.1/30" dev "$host_if"
    ip link set "$host_if" up
    ip netns exec "$ns" ip addr add "$net.2/30" dev "$peer_if"
    ip netns exec "$ns" ip link set "$peer_if" up
    ip netns exec "$ns" ip link set lo up
}

# serve NS ADDR PORT: python3's HTTP server inside the namespace, serving an
# empty directory. Only its accept and response behavior matters here.
serve() {
    local ns=$1 addr=$2 port=$3
    ip netns exec "$ns" python3 -m http.server "$port" --bind "$addr" \
        --directory "$WORKDIR/www" >/dev/null 2>&1 &
}

wait_for_port() {
    local addr=$1 port=$2
    for _ in $(seq 50); do
        if python3 - "$addr" "$port" <<'EOF' 2>/dev/null
import socket, sys
socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=0.2).close()
EOF
        then
            return 0
        fi
        sleep 0.1
    done
    die "service at $addr:$port did not come up"
}

# `pathpulse top` shows the aggregation window in progress, and the daemon
# starts a window at the first event after the previous one ended. Wait until
# the current window is nearly over, so a snapshot covers about five seconds
# instead of whatever fraction of one has passed. Window times come from
# bpf_ktime_get_ns, which is CLOCK_MONOTONIC, as is time.monotonic_ns().
wait_for_window_end() {
    python3 - "$SOCKET" <<'EOF' 2>/dev/null || true
import json
import socket
import sys
import time

conn = socket.socket(socket.AF_UNIX)
conn.settimeout(5)
conn.connect(sys.argv[1])
conn.sendall(b'{"type":"top","limit":1}\n')
data = b""
while True:
    chunk = conn.recv(65536)
    if not chunk:
        break
    data += chunk
    try:
        resp = json.loads(data)
        break
    except ValueError:
        continue
wait = (resp["window"]["end_ns"] - time.monotonic_ns()) / 1e9 - 0.3
if 0 < wait < 10:
    time.sleep(wait)
EOF
}

show_top() {
    echo
    if command -v pathpulse >/dev/null 2>&1 && [ -S "$SOCKET" ]; then
        wait_for_window_end
    fi
    # Room for the host's own traffic: its rows with failures or retransmits
    # rank above checkout's healthy ones.
    if command -v pathpulse >/dev/null 2>&1 && pathpulse top --limit 10; then
        :
    else
        echo "(pathpulse top is not available: is the agent running? systemctl status pathpulse)"
    fi
    echo
}

phase() {
    echo "== $(date +%T) $*"
}

while [ $# -gt 0 ]; do
    case $1 in
        --fault)
            [ $# -ge 2 ] || die "--fault needs loss or delay"
            FAULT=$2
            shift 2
            ;;
        --seconds)
            [ $# -ge 2 ] || die "--seconds needs a number"
            FAULT_SECONDS=$2
            shift 2
            ;;
        --cleanup)
            [ "$(id -u)" -eq 0 ] || die "must run as root"
            teardown
            echo "fault-lab: cleaned up"
            exit 0
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done

case $FAULT in
    loss) NETEM=(loss "$LOSS") ;;
    delay) NETEM=(delay "$DELAY") ;;
    *) die "--fault must be loss or delay, not '$FAULT'" ;;
esac
case $FAULT_SECONDS in
    '' | *[!0-9]*) die "--seconds must be a whole number" ;;
esac
[ "$FAULT_SECONDS" -ge 10 ] || die "--seconds must be at least 10"

[ "$(id -u)" -eq 0 ] || die "must run as root"
for tool in ip tc python3; do
    command -v "$tool" >/dev/null 2>&1 || die "$tool not found"
done
if ip netns list 2>/dev/null | grep -qwE "$INV_NS|$PAY_NS"; then
    die "a previous run left its namespaces behind; run: sudo $0 --cleanup"
fi

trap on_exit EXIT
trap 'exit 130' INT TERM

WORKDIR=$(mktemp -d /tmp/pathpulse-fault-lab.XXXXXX)
mkdir "$WORKDIR/www"

link "$INV_NS" "$INV_HOST" "$INV_PEER" "$INV_NET"
link "$PAY_NS" "$PAY_HOST" "$PAY_PEER" "$PAY_NET"

modprobe -q sch_netem 2>/dev/null || true
if ! tc qdisc add dev "$PAY_HOST" root netem delay 0ms 2>/dev/null; then
    die "tc netem is not available on this kernel; on Ubuntu try: apt install linux-modules-extra-$(uname -r)"
fi
tc qdisc del dev "$PAY_HOST" root

serve "$INV_NS" "$INV_NET.2" "$INV_PORT"
serve "$PAY_NS" "$PAY_NET.2" "$PAY_PORT"
wait_for_port "$INV_NET.2" "$INV_PORT"
wait_for_port "$PAY_NET.2" "$PAY_PORT"

cat >"$WORKDIR/checkout.py" <<'EOF'
import ctypes
import http.client
import sys
import threading
import time

# The agent labels a connection with the calling thread's name, so name
# this process (and the threads it starts) "checkout".
PR_SET_NAME = 15
ctypes.CDLL(None).prctl(PR_SET_NAME, b"checkout", 0, 0, 0)


def call(host, port):
    while True:
        conn = http.client.HTTPConnection(host, port, timeout=3)
        try:
            conn.request("GET", "/")
            conn.getresponse().read()
        except (OSError, http.client.HTTPException):
            pass
        finally:
            conn.close()
        time.sleep(0.2)


for target in sys.argv[1:]:
    host, port = target.rsplit(":", 1)
    threading.Thread(target=call, args=(host, int(port)), daemon=True).start()
threading.Event().wait()
EOF
python3 "$WORKDIR/checkout.py" "$INV_NET.2:$INV_PORT" "$PAY_NET.2:$PAY_PORT" &
CLIENT_PID=$!

echo "checkout calls inventory at $INV_NET.2:$INV_PORT and payments at $PAY_NET.2:$PAY_PORT."
echo "In another terminal, watch it with:  sudo watch -n 1 pathpulse top"
echo "This script also prints a snapshot near the end of each phase."
echo

phase "baseline: both services healthy for ${PHASE_SECONDS}s"
sleep "$PHASE_SECONDS"
show_top

phase "fault: payments gets netem ${NETEM[*]} for ${FAULT_SECONDS}s"
tc qdisc add dev "$PAY_HOST" root netem "${NETEM[@]}"
sleep "$FAULT_SECONDS"
show_top

phase "recovery: fault removed, ${PHASE_SECONDS}s"
tc qdisc del dev "$PAY_HOST" root
sleep "$PHASE_SECONDS"
show_top

phase "done"
if [ "$FAULT" = loss ]; then
    echo "Expected: during the fault, checkout -> $PAY_NET.2:$PAY_PORT ranks first, with"
    echo "RETRANS above zero and a MEAN CONNECT in the hundreds of milliseconds;"
    echo "inventory shows no retransmits; after recovery both edges are clean."
else
    echo "Expected: during the fault, checkout -> $PAY_NET.2:$PAY_PORT shows MEAN CONNECT"
    echo "about $DELAY higher than inventory. Delay alone causes no failures or"
    echo "retransmits, and top ranks those first, so read the MEAN CONNECT column."
fi
