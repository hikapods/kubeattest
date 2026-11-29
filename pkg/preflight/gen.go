package preflight

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-D__TARGET_ARCH_arm64 -I/usr/include" -target bpfel,bpfeb lsmcheck ../../bpf/lsmcheck.bpf.c
