# ADR 0001: C/eBPF with `cilium/ebpf` and `bpf2go`

- Status: accepted
- Date: 2026-09-06

## Decision

Compile restricted C with Clang, generate embedded Go bindings and objects with
`bpf2go`, and load them with `github.com/cilium/ebpf`. Use BTF and CO-RE for
kernel structure access. M0 targets Ubuntu 24.04 x86-64 and emits little-endian
BPF objects only.

Generated `.go` and `.o` files are committed. Target machines need the static Go
binary and a compatible kernel, not Clang, CGo, or libbpf at runtime.

## Why

This exposes the systems concepts the project is meant to teach (kernel hook
selection, verifier constraints, memory layout, byte order, maps, and event
transport) while keeping lifecycle, deployment, and services idiomatic in Go.
It avoids BCC's runtime compiler dependency and avoids binding the agent to CGo.

## Consequences

- Kernel hooks remain compatibility risks. CO-RE relocates fields but cannot
  repair a renamed function, changed prototype, or changed tracepoint layout.
- `pathpulse doctor` must prove that the exact embedded object loads and attaches;
  checking a kernel version or BTF name alone is insufficient.
- Changes to the C ABI require regeneration plus golden-fixture tests.
- ARM64, big-endian targets, and broader kernels are outside M0.

