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
// Reading internal/bpf/connect.bpf.c (pathpulse_connect_entry), a
// bpf_map_update_elem failure (BPF_NOEXIST) does not stop the hook: the code
// falls through unconditionally to the bpf_ringbuf_reserve/emit block for
// connect_started ("Emit connect_started regardless of metadata insert
// success"), so the failure does not make the attempt itself go unobserved.
// It is nonetheless not harmless, and it explains no gap. On a stale-entry
// collision the later connect_outcome carries the stale entry's identity (a
// connection reported under a dead process), and on a full map the outcome is
// lost. Any nonzero delta is therefore reported as a first-class field
// (metadata_insert_fail_delta) and fails the loss claim; it is never an
// excuse for a gap.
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
// Two known sources of overcounting remain in total_explained. Overcounting
// the explained term makes unexplained smaller, which is the favorable
// direction, so these are not conservative:
//
//  1. bpf_ring_reserve_failed lumps together connect_started reserve
//     failures (pathpulse_connect_entry) and retransmit reserve failures
//     (pathpulse_retransmit). Only the former explains a missing attempt.
//  2. go_queue_overflow (internal/agent/engine_linux.go) counts ALL event
//     kinds dropped from eventChan, not just dropped connect_started events.
//
// No new counters are needed to split ring failures by path. Every fentry run
// increments exactly one of insert_ok/insert_fail and exactly one of
// started_emitted/ring_reserve_failed, so connect-path ring failures =
// d(insert_ok + insert_fail) - d(started_emitted).
