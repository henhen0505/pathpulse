package main

// Block-order randomization for the overhead modes. The order of the test and
// control arms is a seeded shuffle with exactly half the blocks test-first.
// The seed is derived from the boot id, so the operator cannot pick an order
// (docs/benchmark-protocol.md, randomization).

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/rand/v2"
	"strings"
)

// seedMethod names the derivation below. Change it with the derivation.
const seedMethod = "pathpulse-bench/overhead/v1"

// Seed sources recorded in the report.
const (
	seedDerived  = "derived"
	seedExplicit = "explicit"
)

// deriveSeed is the first 8 bytes, big-endian, of
// sha256(seedMethod + "|" + bootID + "|" + mode + "|" + load).
func deriveSeed(bootID, mode, load string) uint64 {
	sum := sha256.Sum256([]byte(strings.Join([]string{seedMethod, bootID, mode, load}, "|")))
	return binary.BigEndian.Uint64(sum[:8])
}

// resolveSeed returns the run's seed and where it came from. An explicit seed
// is for plumbing runs. Without one the seed is derived, which needs a boot id:
// an unavailable boot id refuses the run rather than falling back to a seed the
// operator could choose.
func resolveSeed(explicit *uint64, bootID, mode, load string) (uint64, string, error) {
	if explicit != nil {
		return *explicit, seedExplicit, nil
	}
	if bootID == "" || strings.HasPrefix(bootID, "unavailable") {
		return 0, "", fmt.Errorf("cannot derive the block-order seed: boot id is %s; pass --seed for a plumbing run", orEmpty(bootID))
	}
	return deriveSeed(bootID, mode, load), seedDerived, nil
}

func orEmpty(s string) string {
	if s == "" {
		return "empty"
	}
	return s
}

// seedStream is the PCG stream constant. PCG's output for a given
// (seed, stream) is fixed by the algorithm and covered by the Go 1 promise,
// so orders do not change across Go versions.
const seedStream = 0x6f766572

// testFirstSchedule returns n flags, exactly n/2 true (n even), in a
// Fisher-Yates order drawn from seed. The bounded draw is written out here
// instead of using rand.IntN, whose reduction method is not part of the stable
// stream.
func testFirstSchedule(n int, seed uint64) []bool {
	out := make([]bool, n)
	for i := 0; i < n/2; i++ {
		out[i] = true
	}
	rng := rand.New(rand.NewPCG(seed, seedStream))
	for i := n - 1; i > 0; i-- {
		j := int(boundedDraw(rng, uint64(i+1)))
		out[i], out[j] = out[j], out[i]
	}
	return out
}

// boundedDraw is uniform in [0, n) by rejection sampling on Uint64.
func boundedDraw(rng *rand.Rand, n uint64) uint64 {
	threshold := -n % n // 2^64 mod n
	for {
		if v := rng.Uint64(); v >= threshold {
			return v % n
		}
	}
}
