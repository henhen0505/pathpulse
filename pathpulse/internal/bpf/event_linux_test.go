//go:build linux

package bpf

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"testing"
	"unsafe"
)

func TestGeneratedEventV2Layout(t *testing.T) {
	var generated connectEventV2
	if size := unsafe.Sizeof(generated); size != EventV2Size {
		t.Fatalf("generated event size = %d, want %d", size, EventV2Size)
	}

	offsets := map[string]struct {
		got  uintptr
		want uintptr
	}{
		"schema_version":   {unsafe.Offsetof(generated.SchemaVersion), 0},
		"observed_at_ns":   {unsafe.Offsetof(generated.ObservedAtNs), 8},
		"connect_start_ns": {unsafe.Offsetof(generated.ConnectStartNs), 16},
		"cgroup_id":        {unsafe.Offsetof(generated.CgroupId), 24},
		"tgid":             {unsafe.Offsetof(generated.Tgid), 32},
		"tid":              {unsafe.Offsetof(generated.Tid), 36},
		"uid":              {unsafe.Offsetof(generated.Uid), 40},
		"positive_errno":   {unsafe.Offsetof(generated.PositiveErrno), 44},
		"source_addr":      {unsafe.Offsetof(generated.SourceAddr), 48},
		"destination_addr": {unsafe.Offsetof(generated.DestinationAddr), 52},
		"source_port":      {unsafe.Offsetof(generated.SourcePort), 56},
		"destination_port": {unsafe.Offsetof(generated.DestinationPort), 58},
		"retransmit_count": {unsafe.Offsetof(generated.RetransmitCount), 60},
		"command":          {unsafe.Offsetof(generated.Command), 64},
	}
	for name, offset := range offsets {
		if offset.got != offset.want {
			t.Errorf("%s offset = %d, want %d", name, offset.got, offset.want)
		}
	}
}

func TestDecodeEventV1GoldenFixture(t *testing.T) {
	raw := make([]byte, EventV1Size)
	binary.NativeEndian.PutUint16(raw[0:2], SchemaVersionV1)
	raw[2] = EventKindConnectStarted
	raw[3] = AddressFamilyIPv4
	binary.NativeEndian.PutUint64(raw[8:16], 0x0102030405060708)
	binary.NativeEndian.PutUint64(raw[16:24], 0x1112131415161718)
	binary.NativeEndian.PutUint32(raw[24:28], 4200)
	binary.NativeEndian.PutUint32(raw[28:32], 4201)
	binary.NativeEndian.PutUint32(raw[32:36], 1000)
	copy(raw[36:40], []byte{127, 0, 0, 1})
	copy(raw[40:44], []byte{10, 20, 30, 40})
	binary.BigEndian.PutUint16(raw[44:46], 43123)
	binary.BigEndian.PutUint16(raw[46:48], 443)
	copy(raw[48:64], []byte{'c', 'u', 'r', 'l', 0, 'x'})

	event, err := DecodeEventV1(raw)
	if err != nil {
		t.Fatalf("DecodeEventV1() error = %v", err)
	}

	if event.SchemaVersion != 1 || event.Kind != "connect_started" {
		t.Fatalf("unexpected identity fields: %#v", event)
	}
	if event.ObservedAtNS != 0x0102030405060708 || event.CgroupID != 0x1112131415161718 {
		t.Fatalf("native-endian fields decoded incorrectly: %#v", event)
	}
	if event.TGID != 4200 || event.TID != 4201 || event.UID != 1000 {
		t.Fatalf("process fields decoded incorrectly: %#v", event)
	}
	if event.Command != "curl" {
		t.Fatalf("Command = %q, want curl", event.Command)
	}
	if event.Source != netip.MustParseAddrPort("127.0.0.1:43123") {
		t.Fatalf("Source = %s", event.Source)
	}
	if event.Destination != netip.MustParseAddrPort("10.20.30.40:443") {
		t.Fatalf("Destination = %s", event.Destination)
	}
}

func TestDecodeEventV1AcceptsFullLengthCommand(t *testing.T) {
	raw := validFixture()
	copy(raw[48:64], "sixteen-byte-cmd")

	event, err := DecodeEventV1(raw)
	if err != nil {
		t.Fatalf("DecodeEventV1() error = %v", err)
	}
	if event.Command != "sixteen-byte-cmd" {
		t.Fatalf("Command = %q", event.Command)
	}
}

func TestDecodeEventV1RejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		raw  func() []byte
		want error
	}{
		{name: "short", raw: func() []byte { return make([]byte, 63) }, want: ErrEventSize},
		{name: "long", raw: func() []byte { return make([]byte, 65) }, want: ErrEventSize},
		{name: "version", raw: func() []byte { b := validFixture(); binary.NativeEndian.PutUint16(b[:2], 2); return b }, want: ErrEventVersion},
		{name: "kind", raw: func() []byte { b := validFixture(); b[2] = 99; return b }, want: ErrEventKind},
		{name: "family", raw: func() []byte { b := validFixture(); b[3] = 10; return b }, want: ErrEventFamily},
		{name: "reserved", raw: func() []byte { b := validFixture(); b[4] = 1; return b }, want: ErrEventReserved},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeEventV1(tt.raw())
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want errors.Is(%v)", err, tt.want)
			}
		})
	}
}

func validFixture() []byte {
	raw := make([]byte, EventV1Size)
	binary.NativeEndian.PutUint16(raw[0:2], SchemaVersionV1)
	raw[2] = EventKindConnectStarted
	raw[3] = AddressFamilyIPv4
	return raw
}

func validV2Fixture(kind uint8, outcome uint8) []byte {
	raw := make([]byte, EventV2Size)
	binary.NativeEndian.PutUint16(raw[0:2], SchemaVersionV2)
	raw[2] = kind
	raw[3] = AddressFamilyIPv4
	raw[4] = outcome
	return raw
}

func TestDecodeEventV2ConnectStarted(t *testing.T) {
	raw := make([]byte, EventV2Size)
	binary.NativeEndian.PutUint16(raw[0:2], SchemaVersionV2)
	raw[2] = EventKindConnectStarted
	raw[3] = AddressFamilyIPv4
	raw[4] = OutcomeNone
	binary.NativeEndian.PutUint64(raw[8:16], 1000000)
	binary.NativeEndian.PutUint64(raw[24:32], 0xABCD)
	binary.NativeEndian.PutUint32(raw[32:36], 4200)
	binary.NativeEndian.PutUint32(raw[36:40], 4201)
	binary.NativeEndian.PutUint32(raw[40:44], 1000)
	copy(raw[48:52], []byte{127, 0, 0, 1})
	copy(raw[52:56], []byte{10, 20, 30, 40})
	binary.BigEndian.PutUint16(raw[56:58], 43123)
	binary.BigEndian.PutUint16(raw[58:60], 443)
	copy(raw[64:80], []byte{'c', 'u', 'r', 'l', 0})

	event, err := DecodeEventV2(raw)
	if err != nil {
		t.Fatalf("DecodeEventV2() error = %v", err)
	}

	if event.SchemaVersion != 2 {
		t.Fatalf("SchemaVersion = %d", event.SchemaVersion)
	}
	if event.Kind != "connect_started" {
		t.Fatalf("Kind = %q", event.Kind)
	}
	if event.Outcome != "" {
		t.Fatalf("Outcome = %q, want empty", event.Outcome)
	}
	if event.ObservedAtNS != 1000000 {
		t.Fatalf("ObservedAtNS = %d", event.ObservedAtNS)
	}
	if event.CgroupID != 0xABCD {
		t.Fatalf("CgroupID = %d", event.CgroupID)
	}
	if event.TGID != 4200 || event.TID != 4201 || event.UID != 1000 {
		t.Fatalf("process fields: tgid=%d tid=%d uid=%d", event.TGID, event.TID, event.UID)
	}
	if event.Command != "curl" {
		t.Fatalf("Command = %q", event.Command)
	}
	if event.Source != netip.MustParseAddrPort("127.0.0.1:43123") {
		t.Fatalf("Source = %s", event.Source)
	}
	if event.Destination != netip.MustParseAddrPort("10.20.30.40:443") {
		t.Fatalf("Destination = %s", event.Destination)
	}
}

func TestDecodeEventV2ConnectOutcome(t *testing.T) {
	raw := make([]byte, EventV2Size)
	binary.NativeEndian.PutUint16(raw[0:2], SchemaVersionV2)
	raw[2] = EventKindConnectOutcome
	raw[3] = AddressFamilyIPv4
	raw[4] = OutcomeEstablished
	raw[5] = 2                                         // old_state: SYN_SENT
	raw[6] = 1                                         // new_state: ESTABLISHED
	binary.NativeEndian.PutUint64(raw[8:16], 2000000)  // observed
	binary.NativeEndian.PutUint64(raw[16:24], 1000000) // connect_start
	binary.NativeEndian.PutUint64(raw[24:32], 0xABCD)
	binary.NativeEndian.PutUint32(raw[32:36], 4200)
	binary.NativeEndian.PutUint32(raw[36:40], 4201)
	binary.NativeEndian.PutUint32(raw[40:44], 1000)
	binary.NativeEndian.PutUint32(raw[44:48], 0) // errno
	copy(raw[48:52], []byte{127, 0, 0, 1})
	copy(raw[52:56], []byte{10, 20, 30, 40})
	binary.BigEndian.PutUint16(raw[56:58], 43123)
	binary.BigEndian.PutUint16(raw[58:60], 443)
	binary.NativeEndian.PutUint32(raw[60:64], 3) // retransmit_count
	copy(raw[64:80], []byte{'c', 'u', 'r', 'l', 0})

	event, err := DecodeEventV2(raw)
	if err != nil {
		t.Fatalf("DecodeEventV2() error = %v", err)
	}

	if event.Kind != "connect_outcome" || event.Outcome != "established" {
		t.Fatalf("Kind=%q Outcome=%q", event.Kind, event.Outcome)
	}
	if event.OldState != 2 || event.NewState != 1 {
		t.Fatalf("OldState=%d NewState=%d", event.OldState, event.NewState)
	}
	if event.ConnectStartNS != 1000000 {
		t.Fatalf("ConnectStartNS = %d", event.ConnectStartNS)
	}
	if event.RetransmitCount != 3 {
		t.Fatalf("RetransmitCount = %d", event.RetransmitCount)
	}
}

func TestDecodeEventV2Retransmit(t *testing.T) {
	raw := validV2Fixture(EventKindRetransmit, OutcomeNone)
	binary.NativeEndian.PutUint64(raw[16:24], 500000) // connect_start
	binary.NativeEndian.PutUint32(raw[60:64], 7)      // retransmit_count
	copy(raw[64:80], []byte{'n', 'g', 'i', 'n', 'x', 0})

	event, err := DecodeEventV2(raw)
	if err != nil {
		t.Fatalf("DecodeEventV2() error = %v", err)
	}
	if event.Kind != "retransmit" {
		t.Fatalf("Kind = %q", event.Kind)
	}
	if event.Outcome != "" {
		t.Fatalf("Outcome = %q, want empty", event.Outcome)
	}
	if event.ConnectStartNS != 500000 {
		t.Fatalf("ConnectStartNS = %d", event.ConnectStartNS)
	}
	if event.RetransmitCount != 7 {
		t.Fatalf("RetransmitCount = %d", event.RetransmitCount)
	}
	if event.Command != "nginx" {
		t.Fatalf("Command = %q", event.Command)
	}
}

func TestDecodeEventV2SetupError(t *testing.T) {
	raw := validV2Fixture(EventKindConnectOutcome, OutcomeSetupError)
	binary.NativeEndian.PutUint32(raw[44:48], 111) // ECONNREFUSED

	event, err := DecodeEventV2(raw)
	if err != nil {
		t.Fatalf("DecodeEventV2() error = %v", err)
	}
	if event.Outcome != "setup_error" {
		t.Fatalf("Outcome = %q", event.Outcome)
	}
	if event.PositiveErrno != 111 {
		t.Fatalf("PositiveErrno = %d", event.PositiveErrno)
	}
}

func TestDecodeEventV2FullLengthCommand(t *testing.T) {
	raw := validV2Fixture(EventKindConnectStarted, OutcomeNone)
	copy(raw[64:80], "sixteen-byte-cmd")

	event, err := DecodeEventV2(raw)
	if err != nil {
		t.Fatalf("DecodeEventV2() error = %v", err)
	}
	if event.Command != "sixteen-byte-cmd" {
		t.Fatalf("Command = %q", event.Command)
	}
}

func TestDecodeEventV2RejectsInvalidInput(t *testing.T) {
	tests := []struct {
		name string
		raw  func() []byte
		want error
	}{
		{"short", func() []byte { return make([]byte, 79) }, ErrEventSize},
		{"long", func() []byte { return make([]byte, 81) }, ErrEventSize},
		{"version", func() []byte { b := validV2Fixture(1, 0); binary.NativeEndian.PutUint16(b[:2], 3); return b }, ErrEventVersion},
		{"kind", func() []byte { b := validV2Fixture(99, 0); return b }, ErrEventKind},
		{"family", func() []byte { b := validV2Fixture(1, 0); b[3] = 10; return b }, ErrEventFamily},
		{"outcome", func() []byte { b := validV2Fixture(1, 0); b[4] = 99; return b }, ErrEventOutcome},
		{"pad", func() []byte { b := validV2Fixture(1, 0); b[7] = 1; return b }, ErrEventReserved},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := DecodeEventV2(tt.raw())
			if !errors.Is(err, tt.want) {
				t.Fatalf("error = %v, want errors.Is(%v)", err, tt.want)
			}
		})
	}
}

func TestDecodeEventDispatch(t *testing.T) {
	t.Run("v1", func(t *testing.T) {
		raw := validFixture()
		event, err := DecodeEvent(raw)
		if err != nil {
			t.Fatalf("DecodeEvent(v1) error = %v", err)
		}
		if event.SchemaVersion != 1 {
			t.Fatalf("SchemaVersion = %d", event.SchemaVersion)
		}
	})

	t.Run("v2", func(t *testing.T) {
		raw := validV2Fixture(EventKindConnectStarted, OutcomeNone)
		event, err := DecodeEvent(raw)
		if err != nil {
			t.Fatalf("DecodeEvent(v2) error = %v", err)
		}
		if event.SchemaVersion != 2 {
			t.Fatalf("SchemaVersion = %d", event.SchemaVersion)
		}
	})

	t.Run("unknown_version", func(t *testing.T) {
		raw := make([]byte, 80)
		binary.NativeEndian.PutUint16(raw[0:2], 99)
		_, err := DecodeEvent(raw)
		if !errors.Is(err, ErrEventVersion) {
			t.Fatalf("error = %v, want ErrEventVersion", err)
		}
	})

	t.Run("too_short", func(t *testing.T) {
		_, err := DecodeEvent([]byte{0})
		if !errors.Is(err, ErrEventSize) {
			t.Fatalf("error = %v, want ErrEventSize", err)
		}
	})
}
