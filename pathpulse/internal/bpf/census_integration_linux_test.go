//go:build integration && linux

package bpf

import (
	"context"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// conservationResidual is R = F - outcomes - drops - lost - U - e2big from a
// census's own counters and entries.
func conservationResidual(r CensusResult) int64 {
	c := r.Counters
	return int64(c["fentry_entered"]) - int64(c["outcome_emitted"]) - int64(c["outcome_dropped"]) -
		int64(c["stale_outcome_lost"]) - int64(r.Unclaimed) - int64(c["insert_fail_e2big"])
}

func mapCount(t *testing.T, s *Source) int {
	t.Helper()
	var key uint64
	var val connectSockMetadata
	n := 0
	it := s.objects.Connections.Iterate()
	for it.Next(&key, &val) {
		n++
	}
	if err := it.Err(); err != nil {
		t.Fatalf("iterate connections: %v", err)
	}
	return n
}

// After churn the census accepts, its counters pass the sum identities, R is
// 0 from its own counters, and its total equals both the occupancy gauge
// (insert_ok - delete_ok) and an independent walk of the map.
func TestIntegrationCensusAfterChurn(t *testing.T) {
	s := openSource(t)
	drainAll(t, s)
	churn(t, s, "ppcensus", 300)

	res, err := s.Census(context.Background())
	if err != nil {
		t.Fatalf("Census: %v", err)
	}
	if res.Status != CensusOK {
		t.Fatalf("census %s (%s) after %d attempts on a quiet host", res.Status, res.Reason, res.Attempts)
	}
	if res.StatSumsError != "" {
		t.Errorf("stat sums: %s", res.StatSumsError)
	}
	if r := conservationResidual(res); r != 0 {
		t.Errorf("R = %d from the census counters %v (U=%d)", r, res.Counters, res.Unclaimed)
	}
	occupancy := int64(res.Counters["metadata_insert_ok"]) - int64(res.Counters["metadata_delete_ok"])
	if int64(res.Total) != occupancy {
		t.Errorf("total %d != insert_ok - delete_ok = %d", res.Total, occupancy)
	}
	if got := mapCount(t, s); got != int(res.Total) {
		t.Errorf("batch census counted %d entries, an iterate counts %d", res.Total, got)
	}
	if res.ByFlag["delete_claimed"] != 0 || len(res.Stuck) != 0 {
		t.Errorf("accepted census has delete_claimed entries: %v stuck %v", res.ByFlag, res.Stuck)
	}
	t.Logf("census: total=%d unclaimed=%d attempts=%d old=%d", res.Total, res.Unclaimed, res.Attempts, res.OldTotal)

	// With connections held open the entries stay: claimed, unclaimed count 0,
	// and the totals still agree with the gauge and an independent walk.
	const held = 40
	addr := listenAccept(t)
	var conns []net.Conn
	for i := 0; i < held; i++ {
		c, err := net.Dial("tcp4", addr)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		conns = append(conns, c)
	}
	defer func() {
		for _, c := range conns {
			_ = c.Close()
		}
	}()
	time.Sleep(200 * time.Millisecond)
	res, err = s.Census(context.Background())
	if err != nil || res.Status != CensusOK {
		t.Fatalf("census with held connections: %+v, %v", res, err)
	}
	if res.Total < held || res.Unclaimed != 0 {
		t.Errorf("total %d unclaimed %d with %d established connections held", res.Total, res.Unclaimed, held)
	}
	occupancy = int64(res.Counters["metadata_insert_ok"]) - int64(res.Counters["metadata_delete_ok"])
	if int64(res.Total) != occupancy || mapCount(t, s) != int(res.Total) {
		t.Errorf("total %d, gauge %d, walk %d", res.Total, occupancy, mapCount(t, s))
	}
	if r := conservationResidual(res); r != 0 {
		t.Errorf("R = %d with held connections", r)
	}
}

// An unclaimed entry the hooks never saw (an injected stale entry) is counted
// in U, listed once it is old, and moves R by exactly one: the census is how a
// lost outcome shows up.
func TestIntegrationCensusSeesInjectedEntry(t *testing.T) {
	s := openSource(t)
	drainAll(t, s)
	churn(t, s, "ppcensus2", 50)

	base, err := s.Census(context.Background())
	if err != nil || base.Status != CensusOK {
		t.Fatalf("baseline census: %+v, %v", base, err)
	}

	const fakeKey = uint64(0xdead0000)
	meta := connectSockMetadata{Cookie: 0xfeedface, ConnectStartNs: 1, StateWord: flagFexitReady}
	if err := s.objects.Connections.Update(fakeKey, meta, 0); err != nil {
		t.Fatalf("inject entry: %v", err)
	}
	defer func() { _ = s.objects.Connections.Delete(fakeKey) }()

	res, err := s.Census(context.Background())
	if err != nil || res.Status != CensusOK {
		t.Fatalf("census with injected entry: %+v, %v", res, err)
	}
	if res.Total != base.Total+1 || res.Unclaimed != base.Unclaimed+1 {
		t.Errorf("total %d unclaimed %d, want %d and %d", res.Total, res.Unclaimed, base.Total+1, base.Unclaimed+1)
	}
	if r := conservationResidual(res); r != -1 {
		t.Errorf("R = %d with one entry the counters never saw, want -1", r)
	}
	var found bool
	for _, e := range res.Old {
		if e.Cookie == 0xfeedface {
			found = true
			if e.Flags != flagFexitReady || e.AgeNS < uint64(CensusOldAge) {
				t.Errorf("old entry %+v", e)
			}
		}
	}
	if !found {
		t.Error("the aged injected entry is not listed")
	}
}

// An entry stuck with DELETE_CLAIMED is rejected as in flight at first and
// reported as stuck from the third snapshot; the census never accepts it.
func TestIntegrationCensusStuckDelete(t *testing.T) {
	s := openSource(t)
	drainAll(t, s)

	const fakeKey = uint64(0xdead1000)
	meta := connectSockMetadata{Cookie: 0xbadc0de, ConnectStartNs: 1, StateWord: flagFexitReady | flagDeleteClaimed}
	if err := s.objects.Connections.Update(fakeKey, meta, 0); err != nil {
		t.Fatalf("inject entry: %v", err)
	}
	defer func() { _ = s.objects.Connections.Delete(fakeKey) }()

	res, err := s.Census(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != CensusUnstable || res.Reason != CensusReasonStuckDelete || len(res.Stuck) != 1 || res.Stuck[0].Cookie != 0xbadc0de {
		t.Fatalf("census %+v, want unstable with the entry stuck", res)
	}
	if res.Counters != nil {
		t.Error("an unstable census returned counters")
	}
}

// A fentry that has entered but not yet emitted (simulated by moving
// fentry_entered ahead of started_emitted) makes the census refuse the
// snapshot instead of miscounting U.
func TestIntegrationCensusRejectsFentryInFlight(t *testing.T) {
	s := openSource(t)
	drainAll(t, s)

	idx := uint32(statFentryEntered)
	var perCPU []uint64
	if err := s.objects.Stats.Lookup(idx, &perCPU); err != nil {
		t.Fatal(err)
	}
	bumped := append([]uint64(nil), perCPU...)
	bumped[0]++
	if err := s.objects.Stats.Update(idx, bumped, 0); err != nil {
		t.Fatalf("simulate an in-flight fentry: %v", err)
	}
	res, err := s.Census(context.Background())
	// Restore before asserting, so a failure leaves the counters sane.
	cur := make([]uint64, len(perCPU))
	if lerr := s.objects.Stats.Lookup(idx, &cur); lerr == nil {
		cur[0]--
		_ = s.objects.Stats.Update(idx, cur, 0)
	}
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != CensusUnstable || res.Reason != CensusReasonFentryInFlight || res.Counters != nil {
		t.Fatalf("census %s (%s), want unstable fentry_in_flight", res.Status, res.Reason)
	}
}

// Under concurrent connects a census is either correct or a retry. Every
// accepted snapshot has R = 0 from its own counters (so U is right); the rest
// are unstable. Once the load stops, a census is accepted.
func TestIntegrationCensusConcurrentConnects(t *testing.T) {
	s := openSource(t)
	addr := listenAccept(t)
	drainAll(t, s)

	var stop atomic.Bool
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				if c, err := net.DialTimeout("tcp4", addr, time.Second); err == nil {
					_ = c.Close()
				}
				time.Sleep(200 * time.Microsecond)
			}
		}()
	}

	var ok, unstable int
	reasons := map[string]int{}
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		res, err := s.Census(context.Background())
		if err != nil {
			t.Fatalf("Census: %v", err)
		}
		switch res.Status {
		case CensusOK:
			ok++
			if r := conservationResidual(res); r != 0 {
				t.Errorf("accepted census with R = %d (U=%d, counters %v)", r, res.Unclaimed, res.Counters)
			}
			if res.StatSumsError != "" {
				t.Errorf("accepted census with sum error %s", res.StatSumsError)
			}
		case CensusUnstable:
			unstable++
			reasons[res.Reason]++
			if res.Counters != nil {
				t.Error("unstable census carried counters")
			}
		default:
			t.Fatalf("status %q", res.Status)
		}
	}
	stop.Store(true)
	wg.Wait()
	t.Logf("under load: %d accepted, %d unstable (%v)", ok, unstable, reasons)

	// Let the last closes settle, then the census must accept and be exact.
	time.Sleep(300 * time.Millisecond)
	var res CensusResult
	for i := 0; i < 5; i++ {
		var err error
		if res, err = s.Census(context.Background()); err != nil {
			t.Fatal(err)
		}
		if res.Status == CensusOK {
			break
		}
	}
	if res.Status != CensusOK {
		t.Fatalf("census still %s (%s) after the load stopped", res.Status, res.Reason)
	}
	if r := conservationResidual(res); r != 0 {
		t.Errorf("R = %d after the load stopped", r)
	}
}

// Concurrent Census calls are serialized: they all complete.
func TestIntegrationCensusSerialized(t *testing.T) {
	s := openSource(t)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.Census(context.Background()); err != nil {
				t.Errorf("Census: %v", err)
			}
		}()
	}
	wg.Wait()
}

// The program run stats read back; with kernel.bpf_stats_enabled on they move.
func TestIntegrationRunStats(t *testing.T) {
	s := openSource(t)
	if err := unix.Access(bpfStatsEnabledPath, unix.R_OK); err != nil {
		t.Skipf("no %s: %v", bpfStatsEnabledPath, err)
	}
	stats, enabled, err := s.ReadRunStats()
	if err != nil {
		t.Fatalf("ReadRunStats: %v", err)
	}
	for _, k := range []string{
		"run_cnt_connect_entry", "run_time_ns_connect_entry", "run_cnt_state_change_b", "run_cnt_retransmit",
	} {
		if _, ok := stats[k]; !ok {
			t.Errorf("run stats lack %q", k)
		}
	}
	t.Logf("bpf_stats_enabled=%v connect_entry runs=%d", enabled, stats["run_cnt_connect_entry"])
	if !enabled {
		return
	}
	pre := stats["run_cnt_connect_entry"]
	dialAs(t, "ppruns", listenAccept(t), 20)
	post, _, err := s.ReadRunStats()
	if err != nil {
		t.Fatal(err)
	}
	if post["run_cnt_connect_entry"] < pre+20 || post["run_time_ns_connect_entry"] == 0 {
		t.Errorf("run stats did not move: %d -> %d, time %d", pre, post["run_cnt_connect_entry"], post["run_time_ns_connect_entry"])
	}
}
