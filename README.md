# kubeattest

[![CI](https://github.com/hikapods/kubeattest/actions/workflows/ci.yml/badge.svg)](https://github.com/hikapods/kubeattest/actions/workflows/ci.yml)

Restricts which binary inside a Kubernetes pod can read the pod's service-account
token. Enforced in the kernel with BPF LSM hooks, written in Go and C.

## The problem

Every pod gets a service-account token mounted at
`/var/run/secrets/kubernetes.io/serviceaccount/token`. Any process in the container
can read it, so an attacker who gets code execution in the pod can steal the token
and call the Kubernetes API as that pod. File permissions don't help, because
processes in a container usually run as the same user.

kubeattest lets you name the one binary that may open the token. Every other process
gets `EPERM` from the kernel.

## How it works

```
exec("/app/server")                      open(".../serviceaccount/token")
        |                                          |
        v                                          v
 bprm_check_security hook                   file_open hook
 - look up policy for this cgroup           - is this file the protected token?
 - does the binary's (dev, inode)             (compared by dev, inode)
   match the approved binary?               - was this process tagged approved?
 - tag this process approved / not          - yes: allow    no: EPERM + audit event
```

1. `kubeattest run` loads two BPF LSM programs and streams audit events as JSON.
2. `kubeattest register --pid <container pid> --binary <path> --token-path <path>`
   writes a policy for that container's cgroup: one approved binary and one token
   file, both identified by `(dev, inode)`.
3. On every `exec` in that cgroup, the exec hook records whether the new program is
   the approved binary.
4. On every `open` of the token, the open hook allows the approved process and denies
   everything else.

The kernel side only makes allow/deny decisions. It never handles keys or does
cryptography.

## Results

All results come from a Lima VM (Ubuntu 24.04, kernel 6.8.0-147-generic, aarch64,
4 vCPUs) on an Apple M4 Mac, and from a local k3s cluster.

### Attack tests

`test/integration/attack_test.go` runs each attack against the live hooks and asserts
the outcome:

| Attack | Result |
|---|---|
| Rogue binary reads the token | Blocked |
| Byte-identical copy of the approved binary, different path | Blocked |
| Symlink to the token | Blocked |
| Hardlink to the token | Blocked |
| Token opened via `/proc/<pid>/root/...` | Blocked |
| Token read after kubelet-style rotation | **Not blocked** (known gap) |
| Process in a cgroup with no policy | **Not blocked** (known gap, fail-open) |
| Approved binary reads the token (control) | Allowed |

5 attacks blocked, 2 known gaps. Full table, mechanisms and caveats:
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#what-is-blocked).

### Overhead

`open()` latency on the token, enforcer off vs on, p50 over 20 repetitions of 20,000
opens (`make bench`). Two runs, shown as run 1 / run 2:

| | Enforcer off | Enforcer on | Added |
|---|---:|---:|---:|
| Allowed open (approved binary) | 1338 / 1334 ns | 1798 / 1793 ns | +460 / +459 ns (+34%) |
| Denied open (rogue binary) | 1337 / 1334 ns | 1504 / 1461 ns | +167 / +127 ns |

The previous path-matching version added +570 / +546 ns per allowed open in the same
session. p50 is reported because the mean was not reproducible between runs on the
VM. These numbers come from a laptop VM, not a tuned server. Raw output:
[`docs/benchmark-results.md`](docs/benchmark-results.md).

## Demo

`make demo` builds an image with two copies of the same reader binary, starts a pod,
registers one copy as approved, and runs both against the pod's real token. The
output below is trimmed (`...`) and the JWT is redacted. The `operation not
permitted` line comes from the full pod log, because the demo script filters it out.

```
$ make demo
=== registering policy (well inside entrypoint.sh's 15s wait) ===
registered policy: cgroup 217091 may open ".../serviceaccount/..2026_12_21_02_58_19.1673262224/token"
  (resolved from ".../serviceaccount/token"; token dev=44 ino=4)
  only via /proc/387601/root/approved-reader (dev=56 ino=1109452 sha256=9140dc90...)
=== pod logs ===
=== approved-reader (expect success) ===
<JWT redacted>approved-reader exit: 0
=== rogue-reader (expect EPERM / permission denied) ===
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
rogue-reader exit: 1
```

Audit events from `kubeattest run` for the same pod:

```
{"cgroup_id":217091,"decision":"allow","hook":"file_open","path":".../..2026_12_21_02_58_19.1673262224/token","pid_tgid":1665154526079603}
{"cgroup_id":217091,"decision":"deny","hook":"file_open","path":".../..2026_12_21_02_58_19.1673262224/token","pid_tgid":1665176000916088}
```

## Limitations

- **Root on the node is out of scope.** Root can move processes between cgroups or
  unload the BPF programs. SPIRE draws the same line
  ([spiffe/spire#7322](https://github.com/spiffe/spire/issues/7322)).
- **Fail-open.** A cgroup with no registered policy is not enforced at all.
- **Token rotation.** When kubelet rotates the token it writes a new file, and the
  policy stops matching until `register` is run again.
- **Identity is the binary, not the caller.** A process that can run the approved
  binary with its own arguments gets that binary's access.
- **Manual registration.** `register` must run after the container starts and before
  its first `exec` of the approved binary. The demo uses a sleep for this.
- **Inode reuse.** If a protected file is deleted while its policy is still
  registered, a new file that reuses the inode number becomes protected instead. This
  happened in the test suite on ext4.

The full list, including untested items, is in
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

## Running it

Requires Linux with `CONFIG_BPF_LSM=y` and `bpf` in `/sys/kernel/security/lsm`, plus
root. On macOS, use the Lima VM described in
[`docs/DEV_ENVIRONMENT.md`](docs/DEV_ENVIRONMENT.md).

```bash
make test              # unit tests, any OS, no root
make test-integration  # loads the real hooks; root, inside the VM
make demo              # end-to-end on k3s; start `sudo bin/kubeattest run` first
make bench             # open() latency, enforcer off vs on
make generate          # rebuild BPF objects from bpf/*.bpf.c (needs clang)
```

The compiled BPF objects (`pkg/enforcer/*_bpfel.o`) are committed, so `go build` and
`make test` work without clang. Only `make generate` needs the BPF toolchain.

## Layout

```
bpf/                 BPF C: enforcer.bpf.c (the two hooks), common.h (shared structs)
cmd/kubeattest/      CLI: preflight, register, run
pkg/enforcer/        load/attach programs, write policy, decode audit events
pkg/identity/        cgroup IDs, dev/inode encoding, path resolution inside a container
pkg/preflight/       checks that the host can attach BPF LSM programs
test/integration/    root-only tests against the real kernel, incl. the attack suite
test/benchmark/      open() latency benchmark
test/fixtures/       small reader and benchmark binaries used by tests and the demo
demo/                pod manifest, image, and demo script
docs/                threat model, roadmap, dev setup, benchmark output
```

## Design notes

**The token path in the manifest isn't the real path.** Kubelet mounts the token
through symlinks (`token -> ..data/token -> ..<timestamp>/token`). The first version
registered the manifest path, matched nothing, and silently allowed every open.
`register` now resolves the real file inside the container's mount namespace
([`pkg/identity/resolve.go`](pkg/identity/resolve.go)).

**Path matching missed hardlinks.** Comparing the opened path against a registered
string let a hardlink read the token. Matching by `(dev, inode)` blocked it and also
removed a path lookup from every open in a registered pod.

**Kernel and userspace encode device numbers differently.** `stat()` reported device
64769 for the same disk the kernel calls 265289729. Comparing them raw failed every
match ([`pkg/identity/devino.go`](pkg/identity/devino.go)).

**No cryptography in eBPF.** eBPF can't generate keys, build a CSR, or run a TLS
handshake. kubeattest keeps the kernel side to allow/deny on a credential request.
Next on the [roadmap](docs/ROADMAP.md) is gating a SPIRE Workload API socket the same
way.

## License

Apache-2.0. See [LICENSE](LICENSE).
