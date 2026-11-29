# Dev environment

BPF LSM needs a real Linux kernel with `CONFIG_BPF_LSM=y` *and* `bpf` present in the
active LSM list -- not available on macOS, and not guaranteed by a stock cloud/VM image
either (compiled-in support and an active hook are two different things; see the GRUB
step below, which exists because of exactly that gap). This project develops against a
[Lima](https://lima-vm.io/) Ubuntu 24.04 ARM64 VM on Apple Silicon, using the `vz`
driver.

## 1. Create and start the VM

```bash
brew install lima
limactl create --name=kubeattest template://ubuntu-24.04
limactl start kubeattest
```

Lima mounts the host home directory into the VM by default, read-only. This project
edits generated files (bpf2go output) from inside the VM, so the mount needs to be
writable: edit the VM's config (`limactl edit kubeattest`, or directly in
`~/.lima/kubeattest/lima.yaml`) so its `mounts` entry for `location: "~"` also has
`writable: true`, then `limactl stop kubeattest && limactl start kubeattest`.

## 2. Confirm the kernel supports BPF LSM

```bash
limactl shell kubeattest -- uname -r                       # expect 6.8.x on the 24.04 image
limactl shell kubeattest -- zcat /proc/config.gz | grep -E 'CONFIG_BPF_LSM|CONFIG_DEBUG_INFO_BTF'
# expect both =y
limactl shell kubeattest -- cat /sys/kernel/security/lsm
```

**Compiled-in is not the same as active.** On a stock Ubuntu 24.04 cloud image,
`CONFIG_BPF_LSM=y` and `CONFIG_DEBUG_INFO_BTF=y` are both set, but `bpf` is still
missing from `/sys/kernel/security/lsm`'s output (it typically shows something like
`lockdown,capability,landlock,yama,apparmor` with no `bpf`). Verified against this
exact VM, not assumed from documentation. If `bpf` is missing:

```bash
limactl shell kubeattest -- sudo sed -i \
  's/GRUB_CMDLINE_LINUX="\(.*\)"/GRUB_CMDLINE_LINUX="\1 lsm=lockdown,capability,landlock,yama,apparmor,bpf"/' \
  /etc/default/grub
limactl shell kubeattest -- sudo update-grub
limactl stop kubeattest && limactl start kubeattest
limactl shell kubeattest -- cat /sys/kernel/security/lsm   # re-check: must now include "bpf"
```

Adjust the existing `lsm=` list to match whatever this image's default actually is
first (`cat /proc/cmdline` before editing) rather than assuming the list above --
appending `bpf` to the existing list, not replacing it, is what matters.

## 3. Install the toolchain

```bash
limactl shell kubeattest -- sudo apt-get update
limactl shell kubeattest -- sudo apt-get install -y clang llvm libbpf-dev bpftool \
  build-essential git
```

Go: install from the official tarball rather than apt's `golang-go`, which lags behind
this module's `go` directive in `go.mod`.

```bash
limactl shell kubeattest -- bash -c '
  curl -LO https://go.dev/dl/go1.27.4.linux-arm64.tar.gz &&
  sudo rm -rf /usr/local/go &&
  sudo tar -C /usr/local -xzf go1.27.4.linux-arm64.tar.gz
'
# add /usr/local/go/bin to PATH in the VM's shell profile
```

## 4. Generate `bpf/headers/vmlinux.h`

```bash
limactl shell kubeattest -- bash -c '
  sudo bpftool btf dump file /sys/kernel/btf/vmlinux format c > /tmp/vmlinux.h &&
  cp /tmp/vmlinux.h /Users/mahika/kubeattest/bpf/headers/vmlinux.h
'
```

This is generated from the *running* kernel's live BTF, not downloaded -- regenerate it
if the VM's kernel version ever changes. It's large (on the order of 180k lines) and
committed to the repo so a fresh clone doesn't need to regenerate it just to build.

## 5. Verify: the preflight check

```bash
limactl shell kubeattest -- bash -c '
  cd /Users/mahika/kubeattest &&
  export PATH=/usr/local/go/bin:$PATH &&
  go generate ./... &&
  sudo -E go run ./cmd/kubeattest preflight
'
```

Expect `OK: this host can load and attach BPF LSM programs on bprm_check_security`.
This is the actual Phase 0 exit criterion -- don't move on to `bpf/enforcer.bpf.c` until
this passes for real, not just because the steps above were followed.

## Everyday workflow

Edit files on macOS as normal (the mounted path is shared); run anything that touches
BPF -- `go generate`, `go build` of `cmd/kubeattest`, `go run`, the integration suite --
via `limactl shell kubeattest`, from `/Users/mahika/kubeattest` (Lima mirrors the host
path inside the VM, not `~`). Plain `go build`/`go test` on the pure-Go packages
(`pkg/enforcer`'s encode/decode, `pkg/identity`) work fine on the macOS host directly;
see the README's "Building and testing" section for which is which.

### A real debugging tool worth knowing about: `trace_pipe`

`bpf_printk()` calls inside `bpf/*.bpf.c` (temporary, never committed) show up here:

```bash
limactl shell kubeattest -- sudo cat /sys/kernel/debug/tracing/trace_pipe
```

This is how the dev_t-encoding mismatch and the memset-dead-store bug documented in
`bpf/enforcer.bpf.c`'s comments were actually found -- by reading real kernel-side
values here, not by guessing from the C source.
