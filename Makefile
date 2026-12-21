# This project has a hard split between code that touches BPF (needs Linux, root, and
# a kernel with BPF LSM active -- see docs/DEV_ENVIRONMENT.md) and pure decision/data
# logic (testable anywhere). `generate`, `test-integration`, and `demo` only make sense
# run inside the Lima dev VM; `build` and `test` work on any machine, including the
# macOS host these targets are usually invoked from.

.PHONY: generate build test test-integration vmlinux-header demo demo-rotation bench

generate:
	go generate ./...

build:
	go build ./...

test:
	go vet ./...
	go test ./...

test-integration:
	go vet -tags integration ./test/...
	sudo env "PATH=$$PATH" go test -tags integration -v ./test/integration/...

vmlinux-header:
	bpftool btf dump file /sys/kernel/btf/vmlinux format c > bpf/headers/vmlinux.h

demo:
	./demo/run-demo.sh

# Real kubelet token rotation, with and without `register --watch`. Takes
# ~10 minutes (600s tokens). Same prerequisites as `demo`.
demo-rotation:
	./demo/run-rotation-demo.sh

# open() latency on the protected token path, enforcer off vs on. Root + BPF
# LSM required: run inside the Lima VM. Writes docs/benchmark-results.md.
BENCH_REPS ?= 20
bench:
	go vet -tags integration ./test/benchmark/
	sudo env "PATH=$$PATH" go run -tags integration ./test/benchmark -reps $(BENCH_REPS) -out docs/benchmark-results.md
