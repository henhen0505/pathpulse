//go:build linux

package bpf

import (
	"testing"

	"github.com/cilium/ebpf"
)

// TestEntryHookAttachesLast pins the attach order: the fentry hook is the only
// one that creates metadata entries, so it must go live after every hook that
// deletes or completes them. This needs no privileges; it only inspects the
// ordered list Open attaches from.
func TestEntryHookAttachesLast(t *testing.T) {
	objects := &connectObjects{
		connectPrograms: connectPrograms{
			PathpulseConnectEntry: &ebpf.Program{},
			PathpulseConnectExit:  &ebpf.Program{},
			PathpulseStateChange:  &ebpf.Program{},
			PathpulseStateChangeB: &ebpf.Program{},
			PathpulseRetransmit:   &ebpf.Program{},
		},
	}

	specs := attachSpecs(objects)
	if len(specs) != 5 {
		t.Fatalf("len(attachSpecs) = %d, want 5", len(specs))
	}
	last := specs[len(specs)-1]
	if last.name != "fentry/tcp_v4_connect" || last.program != objects.PathpulseConnectEntry {
		t.Fatalf("last attach = %q, want fentry/tcp_v4_connect with the connect-entry program", last.name)
	}
	for _, spec := range specs[:len(specs)-1] {
		if spec.program == objects.PathpulseConnectEntry {
			t.Fatalf("connect-entry program attached early as %q", spec.name)
		}
	}
	for _, want := range []*ebpf.Program{
		objects.PathpulseConnectExit, objects.PathpulseStateChange, objects.PathpulseStateChangeB, objects.PathpulseRetransmit,
	} {
		found := false
		for _, spec := range specs {
			found = found || spec.program == want
		}
		if !found {
			t.Fatalf("a cleanup hook program is missing from attachSpecs")
		}
	}
}
