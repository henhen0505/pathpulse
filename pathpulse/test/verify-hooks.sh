#!/usr/bin/env bash
#
# Run on the Ubuntu 24.04 VM to verify M1 hook availability.
# Requires: root (or CAP_BPF+CAP_PERFMON), bpftool, kernel with BTF.
#
# Usage: sudo bash verify-hooks.sh

set -euo pipefail

RED='\033[0;31m'
GREEN='\033[0;32m'
NC='\033[0m'

pass() { printf "${GREEN}PASS${NC} %s\n" "$1"; }
fail() { printf "${RED}FAIL${NC} %s\n" "$1"; }

echo "=== PathPulse M1 Hook Verification ==="
echo ""
echo "Kernel: $(uname -r)"
echo "Arch:   $(uname -m)"
echo ""

# 1. Check BTF availability
echo "--- BTF ---"
if [ -f /sys/kernel/btf/vmlinux ]; then
    pass "kernel BTF present"
else
    fail "kernel BTF missing (/sys/kernel/btf/vmlinux)"
    echo "  hint: use a kernel built with CONFIG_DEBUG_INFO_BTF=y"
    exit 1
fi

# 2. Check tcp_v4_connect in BTF (fentry/fexit target)
echo ""
echo "--- fentry/fexit targets ---"
if bpftool btf dump file /sys/kernel/btf/vmlinux format c 2>/dev/null | grep -q 'int tcp_v4_connect'; then
    pass "tcp_v4_connect found in kernel BTF"
else
    if bpftool btf dump file /sys/kernel/btf/vmlinux 2>/dev/null | grep -q 'tcp_v4_connect'; then
        pass "tcp_v4_connect found in kernel BTF (raw format)"
    else
        fail "tcp_v4_connect not found in kernel BTF"
        echo "  hint: fentry/fexit requires the function to be in BTF"
    fi
fi

# 3. Check tracepoint availability
echo ""
echo "--- Tracepoints ---"

TRACEFS=""
if [ -d /sys/kernel/tracing ]; then
    TRACEFS=/sys/kernel/tracing
elif [ -d /sys/kernel/debug/tracing ]; then
    TRACEFS=/sys/kernel/debug/tracing
else
    fail "tracefs not found"
    echo "  hint: mount debugfs or tracefs"
fi

if [ -n "$TRACEFS" ]; then
    # inet_sock_set_state
    if [ -f "$TRACEFS/events/sock/inet_sock_set_state/format" ]; then
        pass "tracepoint/sock/inet_sock_set_state exists"
        echo "  format:"
        head -20 "$TRACEFS/events/sock/inet_sock_set_state/format" | sed 's/^/    /'
    else
        fail "tracepoint/sock/inet_sock_set_state not found"
    fi

    echo ""

    # tcp_retransmit_skb
    if [ -f "$TRACEFS/events/tcp/tcp_retransmit_skb/format" ]; then
        pass "tracepoint/tcp/tcp_retransmit_skb exists"
        echo "  format:"
        head -20 "$TRACEFS/events/tcp/tcp_retransmit_skb/format" | sed 's/^/    /'
    else
        fail "tracepoint/tcp/tcp_retransmit_skb not found"
    fi
fi

# 4. Check tp_btf availability (typed tracepoint programs)
echo ""
echo "--- tp_btf availability ---"

if bpftool btf dump file /sys/kernel/btf/vmlinux 2>/dev/null | grep -q 'btf_trace_inet_sock_set_state'; then
    pass "btf_trace_inet_sock_set_state found — tp_btf/inet_sock_set_state should work"
else
    fail "btf_trace_inet_sock_set_state not found — use raw SEC(\"tracepoint/...\") instead of tp_btf"
fi

if bpftool btf dump file /sys/kernel/btf/vmlinux 2>/dev/null | grep -q 'btf_trace_tcp_retransmit_skb'; then
    pass "btf_trace_tcp_retransmit_skb found — tp_btf/tcp_retransmit_skb should work"
else
    fail "btf_trace_tcp_retransmit_skb not found — use raw SEC(\"tracepoint/...\") instead of tp_btf"
fi

# 5. Check fentry attach capability
echo ""
echo "--- Attach capability ---"

if bpftool feature probe kernel 2>/dev/null | grep -q 'bpf_tracing.*available'; then
    pass "BPF tracing programs supported"
elif bpftool feature probe kernel 2>/dev/null | grep -q 'have_tracing_prog_type.*TRUE'; then
    pass "BPF tracing program type available"
else
    echo "WARN could not confirm BPF tracing support via bpftool feature probe"
    echo "  (this check is best-effort; the real test is loading the object)"
fi

echo ""
echo "=== Verification complete ==="
echo ""
echo "Next steps:"
echo "  1. If all PASS, the C code can use fentry/fexit for tcp_v4_connect"
echo "     and tp_btf (or raw tracepoint) for the two tracepoints."
echo "  2. Copy the tracepoint format output above into your implementation notes."
echo "  3. Run 'go generate ./internal/bpf' after writing the new C code."
