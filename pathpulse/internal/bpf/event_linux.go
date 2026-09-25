//go:build linux

package bpf

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

const (
	EventV1Size             = 64
	EventV2Size             = 80
	SchemaVersionV1         = 1
	SchemaVersionV2         = 2
	EventKindConnectStarted = 1
	EventKindConnectOutcome = 2
	EventKindRetransmit     = 3
	AddressFamilyIPv4       = 2

	OutcomeNone                  = 0
	OutcomeEstablished           = 1
	OutcomeSetupError            = 2
	OutcomeCloseError            = 3
	OutcomeUnknownCanceled       = 4
	OutcomeInternalInconsistency = 5
)

var (
	ErrEventSize     = errors.New("invalid event size")
	ErrEventVersion  = errors.New("unsupported event schema version")
	ErrEventKind     = errors.New("unsupported event kind")
	ErrEventFamily   = errors.New("unsupported address family")
	ErrEventReserved = errors.New("non-zero reserved event field")
	ErrEventOutcome  = errors.New("unsupported outcome value")
)

var eventKindNames = map[uint8]string{
	EventKindConnectStarted: "connect_started",
	EventKindConnectOutcome: "connect_outcome",
	EventKindRetransmit:     "retransmit",
}

var outcomeNames = map[uint8]string{
	OutcomeNone:                  "",
	OutcomeEstablished:           "established",
	OutcomeSetupError:            "setup_error",
	OutcomeCloseError:            "close_error",
	OutcomeUnknownCanceled:       "unknown_canceled",
	OutcomeInternalInconsistency: "internal_inconsistency",
}

// Event is the normalized user-space form of the fixed-width kernel event.
// ObservedAtNS uses the kernel monotonic clock and is not a wall-clock time.
type Event struct {
	SchemaVersion   uint16         `json:"schema_version"`
	Kind            string         `json:"kind"`
	Outcome         string         `json:"outcome,omitempty"`
	OldState        uint8          `json:"old_state,omitempty"`
	NewState        uint8          `json:"new_state,omitempty"`
	TGID            uint32         `json:"tgid"`
	TID             uint32         `json:"tid"`
	UID             uint32         `json:"uid"`
	Command         string         `json:"command"`
	Source          netip.AddrPort `json:"source"`
	Destination     netip.AddrPort `json:"destination"`
	CgroupID        uint64         `json:"cgroup_id"`
	ObservedAtNS    uint64         `json:"observed_at_ns"`
	ConnectStartNS  uint64         `json:"connect_start_ns,omitempty"`
	PositiveErrno   uint32         `json:"positive_errno,omitempty"`
	RetransmitCount uint32         `json:"retransmit_count,omitempty"`
}

// DecodeEventV1 decodes the explicit event_v1 ABI. Scalar metadata is native
// endian; the tuple bytes are decoded as network endian.
func DecodeEventV1(raw []byte) (Event, error) {
	if len(raw) != EventV1Size {
		return Event{}, fmt.Errorf("%w: got %d bytes, want %d", ErrEventSize, len(raw), EventV1Size)
	}

	version := binary.NativeEndian.Uint16(raw[0:2])
	if version != SchemaVersionV1 {
		return Event{}, fmt.Errorf("%w: %d", ErrEventVersion, version)
	}
	if raw[2] != EventKindConnectStarted {
		return Event{}, fmt.Errorf("%w: %d", ErrEventKind, raw[2])
	}
	if raw[3] != AddressFamilyIPv4 {
		return Event{}, fmt.Errorf("%w: %d", ErrEventFamily, raw[3])
	}
	if binary.NativeEndian.Uint32(raw[4:8]) != 0 {
		return Event{}, ErrEventReserved
	}

	var sourceBytes, destinationBytes [4]byte
	copy(sourceBytes[:], raw[36:40])
	copy(destinationBytes[:], raw[40:44])

	commandBytes := raw[48:64]
	if nul := indexByte(commandBytes, 0); nul >= 0 {
		commandBytes = commandBytes[:nul]
	}

	return Event{
		SchemaVersion: version,
		Kind:          "connect_started",
		TGID:          binary.NativeEndian.Uint32(raw[24:28]),
		TID:           binary.NativeEndian.Uint32(raw[28:32]),
		UID:           binary.NativeEndian.Uint32(raw[32:36]),
		Command:       strings.ToValidUTF8(string(commandBytes), "\uFFFD"),
		Source: netip.AddrPortFrom(
			netip.AddrFrom4(sourceBytes),
			binary.BigEndian.Uint16(raw[44:46]),
		),
		Destination: netip.AddrPortFrom(
			netip.AddrFrom4(destinationBytes),
			binary.BigEndian.Uint16(raw[46:48]),
		),
		CgroupID:     binary.NativeEndian.Uint64(raw[16:24]),
		ObservedAtNS: binary.NativeEndian.Uint64(raw[8:16]),
	}, nil
}

// DecodeEventV2 decodes the 80-byte event_v2 ABI (ADR 0004).
func DecodeEventV2(raw []byte) (Event, error) {
	if len(raw) != EventV2Size {
		return Event{}, fmt.Errorf("%w: got %d bytes, want %d", ErrEventSize, len(raw), EventV2Size)
	}

	version := binary.NativeEndian.Uint16(raw[0:2])
	if version != SchemaVersionV2 {
		return Event{}, fmt.Errorf("%w: %d", ErrEventVersion, version)
	}

	kindStr, ok := eventKindNames[raw[2]]
	if !ok {
		return Event{}, fmt.Errorf("%w: %d", ErrEventKind, raw[2])
	}
	if raw[3] != AddressFamilyIPv4 {
		return Event{}, fmt.Errorf("%w: %d", ErrEventFamily, raw[3])
	}

	outcomeStr, ok := outcomeNames[raw[4]]
	if !ok {
		return Event{}, fmt.Errorf("%w: %d", ErrEventOutcome, raw[4])
	}
	if raw[7] != 0 {
		return Event{}, ErrEventReserved
	}

	var sourceBytes, destinationBytes [4]byte
	copy(sourceBytes[:], raw[48:52])
	copy(destinationBytes[:], raw[52:56])

	commandBytes := raw[64:80]
	if nul := indexByte(commandBytes, 0); nul >= 0 {
		commandBytes = commandBytes[:nul]
	}

	return Event{
		SchemaVersion: version,
		Kind:          kindStr,
		Outcome:       outcomeStr,
		OldState:      raw[5],
		NewState:      raw[6],
		TGID:          binary.NativeEndian.Uint32(raw[32:36]),
		TID:           binary.NativeEndian.Uint32(raw[36:40]),
		UID:           binary.NativeEndian.Uint32(raw[40:44]),
		Command:       strings.ToValidUTF8(string(commandBytes), "�"),
		Source: netip.AddrPortFrom(
			netip.AddrFrom4(sourceBytes),
			binary.BigEndian.Uint16(raw[56:58]),
		),
		Destination: netip.AddrPortFrom(
			netip.AddrFrom4(destinationBytes),
			binary.BigEndian.Uint16(raw[58:60]),
		),
		CgroupID:        binary.NativeEndian.Uint64(raw[24:32]),
		ObservedAtNS:    binary.NativeEndian.Uint64(raw[8:16]),
		ConnectStartNS:  binary.NativeEndian.Uint64(raw[16:24]),
		PositiveErrno:   binary.NativeEndian.Uint32(raw[44:48]),
		RetransmitCount: binary.NativeEndian.Uint32(raw[60:64]),
	}, nil
}

// DecodeEvent dispatches on schema_version in the first two bytes.
func DecodeEvent(raw []byte) (Event, error) {
	if len(raw) < 2 {
		return Event{}, fmt.Errorf("%w: got %d bytes, need at least 2", ErrEventSize, len(raw))
	}
	switch version := binary.NativeEndian.Uint16(raw[0:2]); version {
	case SchemaVersionV1:
		return DecodeEventV1(raw)
	case SchemaVersionV2:
		return DecodeEventV2(raw)
	default:
		return Event{}, fmt.Errorf("%w: %d", ErrEventVersion, version)
	}
}

func indexByte(value []byte, target byte) int {
	for i, current := range value {
		if current == target {
			return i
		}
	}
	return -1
}
