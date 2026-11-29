# This project has a hard split between code that touches BPF (needs Linux, root, and
# a kernel with BPF LSM active -- see docs/DEV_ENVIRONMENT.md) and pure decision/data
# logic (testable anywhere). `generate`, `test-integration`, and `demo` only make sense
# run inside the Lima dev VM; `build` and `test` work on any machine, including the
# macOS host these targets are usually invoked from.

.PHONY: generate build test test-integration vmlinux-header demo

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
