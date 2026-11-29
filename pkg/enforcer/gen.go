package enforcer

// Flags here must match what was verified manually against the real kernel
// verifier while developing bpf/enforcer.bpf.c (see git history / the plan)
// -D__TARGET_ARCH_arm64 for this project's Lima dev VM; cross-compiling for
// x86_64 would need -D__TARGET_ARCH_x86.
//
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-D__TARGET_ARCH_arm64 -I/usr/include" -target bpfel,bpfeb enforcer ../../bpf/enforcer.bpf.c
