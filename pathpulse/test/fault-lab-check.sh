#!/usr/bin/env bash
#
# Checks the output of scripts/fault-lab.sh (loss fault, the default) for the
# diagnosis the install kit tells users to expect from `top`:
#   baseline  both checkout edges present, RETRANS 0
#   fault     checkout -> payments present with RETRANS above zero and listed
#             above inventory; inventory present, RETRANS 0
#   recovery  both checkout edges present, RETRANS 0
#
# Usage: test/fault-lab-check.sh LAB_OUTPUT
#
# CI runs it on the lab's output; it also works on a saved run from a VM.

set -euo pipefail

if [ $# -ne 1 ]; then
    echo "usage: $0 LAB_OUTPUT" >&2
    exit 2
fi

awk -v inv=10.203.1.2:8080 -v pay=10.203.2.2:8443 '
function fail(msg) {
    print "fault-lab-check: " msg > "/dev/stderr"
    bad = 1
}

function clean(p, dest) {
    if (!((p, dest) in retrans))
        fail(p ": no checkout -> " dest " row")
    else if (retrans[p, dest] != 0)
        fail(p ": checkout -> " dest " has RETRANS " retrans[p, dest] ", want 0")
}

# A run saved on Windows has CRLF line ends.
{ sub(/\r$/, "") }

# Phase headers look like "== 15:43:21 fault: payments gets ...".
$1 == "==" && $3 ~ /:$/ {
    phase = substr($3, 1, length($3) - 1)
    rank = 0
    next
}
$1 == "==" && $3 == "done" {
    done = 1
    next
}

# Table rows: WORKLOAD DESTINATION ATTEMPTS ESTAB FAIL RETRANS MEAN-CONNECT.
$1 == "checkout" && ($2 == inv || $2 == pay) {
    rank++
    retrans[phase, $2] = $6
    order[phase, $2] = rank
}

END {
    if (!done)
        fail("the lab did not reach its done line")
    clean("baseline", inv)
    clean("baseline", pay)
    if (!(("fault", pay) in retrans))
        fail("fault: no checkout -> " pay " row")
    else if (retrans["fault", pay] <= 0)
        fail("fault: checkout -> " pay " has RETRANS 0, want above zero")
    clean("fault", inv)
    if (("fault", inv) in order && ("fault", pay) in order && order["fault", inv] < order["fault", pay])
        fail("fault: inventory is listed above payments")
    clean("recovery", inv)
    clean("recovery", pay)
    if (bad)
        exit 1
    print "fault-lab-check: ok (fault: payments RETRANS " retrans["fault", pay] ")"
}
' "$1"
