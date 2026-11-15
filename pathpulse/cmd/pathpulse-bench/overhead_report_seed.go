package main

// overhead-report seed checks. The block order of an on-off or A/A report is a
// pure function of its seed, and the seed of the boot, load and mode, so the
// operator cannot pick an order (docs/benchmark-protocol.md, randomization).
// The report re-derives both.
//
// An explicit seed, another derivation method, or a seed that is not the
// derived one makes the result unpublishable. Recorded orders that differ from
// the orders the seed generates are a refusal: the orders were edited, or the
// generator has drifted from the collector.

import (
	"fmt"
	"slices"
)

// Unpublishable reason codes owned by this file.
const (
	codeSeedExplicit       = "seed_explicit"
	codeSeedMethodMismatch = "seed_method_mismatch"
	codeSeedNotDerived     = "seed_not_derived"
)

// seedChecks judges one on-off or A/A input's seed and block orders. An
// unparseable load is refused by regateInput, so it is skipped here.
func seedChecks(in overheadInput) (refusals, unpublishable []string) {
	rep := in.Rep
	load, err := parseLoadSpec(rep.Load)
	if err != nil {
		return nil, nil
	}
	if rep.SeedMethod != seedMethod {
		unpublishable = append(unpublishable, fmt.Sprintf("%s: %s: seed_method %q, this binary's is %q", codeSeedMethodMismatch, in.Path, rep.SeedMethod, seedMethod))
	}
	switch {
	case rep.SeedSource == seedExplicit:
		unpublishable = append(unpublishable, fmt.Sprintf("%s: %s: the seed was given with --seed, not derived from the boot", codeSeedExplicit, in.Path))
	case rep.SeedSource != seedDerived:
		unpublishable = append(unpublishable, fmt.Sprintf("%s: %s: seed_source is %q, not %q", codeSeedNotDerived, in.Path, rep.SeedSource, seedDerived))
	default:
		boot := rep.Provenance.Host.BootID
		if want := deriveSeed(boot, rep.OverheadMode, load.String()); rep.Seed != want {
			unpublishable = append(unpublishable, fmt.Sprintf("%s: %s: seed %d is not the one derived from boot_id %q, mode %q, load %q (%d)", codeSeedNotDerived, in.Path, rep.Seed, boot, rep.OverheadMode, load.String(), want))
		}
	}

	orders, err := blockOrders(rep.OverheadMode, rep.Requested, rep.Seed)
	if err != nil {
		return append(refusals, fmt.Sprintf("%s: cannot regenerate the block orders: %v", in.Path, err)), unpublishable
	}
	if len(rep.BlockOrder) != len(orders) {
		refusals = append(refusals, fmt.Sprintf("%s: block_order has %d entries, the seed generates %d", in.Path, len(rep.BlockOrder), len(orders)))
	}
	for i, o := range rep.BlockOrder {
		if i < len(orders) && o != orders[i] {
			refusals = append(refusals, fmt.Sprintf("%s: block_order[%d] is %v, the seed generates %v: the orders were edited or the generator drifted", in.Path, i, o, orders[i]))
			break
		}
	}
	for _, b := range rep.Blocks {
		if b.Index < 0 || b.Index >= len(orders) {
			refusals = append(refusals, fmt.Sprintf("%s: block index %d is outside the %d requested blocks", in.Path, b.Index, len(orders)))
			continue
		}
		if !slices.Equal(b.Order, orders[b.Index][:]) {
			refusals = append(refusals, fmt.Sprintf("%s: block %d ran in order %v, the seed generates %v: the orders were edited or the generator drifted", in.Path, b.Index, b.Order, orders[b.Index]))
			break
		}
	}
	return refusals, unpublishable
}
