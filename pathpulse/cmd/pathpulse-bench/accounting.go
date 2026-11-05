package main

// Event-loss accounting formula (rate-sweep mode).
//
// Let d(X) = post[X] - pre[X] across a measurement window's /metrics
// snapshots:
//
//	total_explained = d(bpf_ring_reserve_failed) + d(go_queue_overflow)
//	unexplained      = max(0, generator_n - observed_attempts - total_explained)
//
// bpf_metadata_insert_fail is deliberately excluded from total_explained.
// Reading internal/bpf/connect.bpf.c (pathpulse_connect_entry, lines
// 269-283) shows that a bpf_map_update_elem failure only means the
// connections map entry for that socket never got stored -- the code falls
// through unconditionally (no early return) to the bpf_ringbuf_reserve/
// emit block for connect_started ("Emit connect_started regardless of
// metadata insert success"). So a metadata-insert failure means the
// connection's later connect_outcome event will lack enrichment, not that
// the connect_started attempt itself goes unobserved. Only a
// bpf_ringbuf_reserve failure (bpf_ring_reserve_failed) causes an early
// return that would make the attempt go unobserved. Including
// metadata_insert_fail in total_explained inflated the denominator and
// made unexplained artificially small under load heavy enough to fill the
// connections map (65,536 slots). It is still reported per-run (as
// delta_bpf_metadata_insert_fail_informational_only) so a reader can see
// it, but it is not folded into total_explained.
//
// bpf_outcome_dropped is deliberately excluded from total_explained, but
// NOT for the reason originally proposed ("outcome_dropped is a subset of
// ring_reserve_failed, so including both would double-count"). Reading
// internal/bpf/connect.bpf.c shows that is not what the code does:
// ring_reserve_failed and outcome_dropped increment at two different
// bpf_ringbuf_reserve() call sites for two different event kinds --
// ring_reserve_failed fires when the ring is full for a connect_started or
// retransmit event (pathpulse_connect_entry, pathpulse_retransmit), while
// outcome_dropped fires when the ring is full for a connect_outcome event
// (try_emit_outcome). They are not the same counter observed from two
// paths, and neither is a strict subset of the other: a given socket could
// in principle contribute to both, to only one, or to neither, independent
// of the other.
//
// The exclusion is still correct here, for a different reason: this
// formula's generator_n and observed_attempts both measure *attempts*
// (connect_started-derived counts), and connect_started emission succeeds
// or fails independently of whatever later happens to that same socket's
// outcome event -- pathpulse_connect_entry emits connect_started
// unconditionally, before any outcome exists to drop. outcome_dropped
// therefore has no bearing on whether an attempt was observed; it explains
// missing *outcomes*, not missing *attempts*, which is a question this
// formula isn't asking. It is still reported per-run (as
// delta_bpf_outcome_dropped_informational_only) so a reader can see it, but
// it is not folded into total_explained.
//
// Two known, harmless sources of conservative overcounting remain in
// total_explained (documented here rather than fixed, since fixing either
// would require new, more granular BPF/engine counters -- out of scope for
// this formula):
//
//  1. bpf_ring_reserve_failed lumps together connect_started reserve
//     failures (pathpulse_connect_entry, connect.bpf.c line 281) and
//     retransmit reserve failures (pathpulse_retransmit, connect.bpf.c
//     line 419). Only the former actually explains a missing attempt; the
//     retransmit one is unrelated to attempts. This slightly inflates
//     total_explained, but harmlessly at realistic retransmit rates.
//  2. go_queue_overflow (internal/agent/engine_linux.go) counts ALL event
//     kinds dropped from eventChan, not just dropped connect_started
//     events. Same conservative-overcounting pattern as (1).
