//go:build linux

package bpf

//go:generate go tool bpf2go -cc clang-18 -strip llvm-strip-18 -target bpfel -tags linux -type event_v2 connect connect.bpf.c -- -I./include -O2 -g -std=gnu11 -Wall -Werror -D__TARGET_ARCH_x86
