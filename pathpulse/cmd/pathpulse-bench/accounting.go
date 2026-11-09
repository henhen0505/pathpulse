package main

// Attempt-loss accounting formula (rate-sweep mode).
//
// Over the steady phase, polls of /api/v1/top are folded per aggregator
// window: for each pair of consecutive polls in the same window, the change
// in the own-comm attempts sum goes to observed_attempts_clean and the change
// in the generator's attempt count goes to generator_n_clean. A poll interval
// that straddles a rotation is left out of both, which removes the bias of
// counting a window only up to its last poll. Then, with d(X) = the steady
// phase's /metrics delta:
//
//	missing_attempts_clean = generator_n_clean - observed_attempts_clean
//	explained_clean        = connect-path ring failures
//	                         + d(go_queue_overflow)
//	                         + d(go_edge_cardinality_overflow)
//	unexplained_clean_lower_bound = missing_attempts_clean - explained_clean
//
// Every fentry run increments exactly one of insert_ok/insert_fail and
// exactly one of started_emitted/ring_reserve_failed, so connect-path ring
// failures = d(insert_ok + insert_fail) - d(started_emitted). The counters
// are host-wide, so explained_clean can only be overcounted, which leans
// favorable; that is why the figure is a lower bound.
//
// bpf_metadata_insert_fail is not an explanation. A failed insert can leave a
// connection reported under a stale identity or lose its outcome, so any
// nonzero delta is reported as metadata_insert_fail_delta and fails the claim.
//
// bpf_outcome_dropped is not in explained_clean: it counts dropped
// connect_outcome events, which never make an attempt unobserved.
//
// loss_status is decided against a tolerance fixed before the run
// (--loss-tolerance), because latency offsets cancel only in expectation and
// clean runs show small signed values. Foreign-comm edges to the destination
// or a missing count below -tolerance make a run contaminated.
