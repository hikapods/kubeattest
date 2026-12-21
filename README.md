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
   the approved binary. The flag lives in task-local storage on the process, so all
   of its threads share it and it disappears when the process exits.
4. On every `open` of the token, the open hook allows the approved process and denies
   everything else.
5. With `register --watch`, kubeattest keeps the policy current when kubelet rotates
   the token, and removes it when the pod goes away.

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
| Forked process lands on a dead approved process's PID | Blocked |
| Token read after rotation, `register --watch` | Blocked |
| Token read after rotation, `register` without `--watch` | **Not blocked** (known gap) |
| New token read during rotation, before `..data` is swapped | **Not blocked** (known gap) |
| Process in a cgroup with no policy | **Not blocked** (known gap, fail-open) |
| Approved binary reads the token (control) | Allowed |
| Approved binary reads the token from a second thread (control) | Allowed |

7 attacks blocked, 3 known gaps. Full table, mechanisms and caveats:
[`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#what-is-blocked).

### Overhead

`open()` latency on the token (`make bench`, p50 over 20,000 opens × 20–30
repetitions per run). With the enforcer on, an allowed open took 1.7–1.9 µs in
every run. How much of that the enforcer *adds* depends on the day, because the
enforcer-off baseline moved:

| Same build, two days | Enforcer off | Enforcer on | Added per allowed open |
|---|---:|---:|---:|
| 2026-12-20 (2 runs) | 1338 / 1334 ns | 1798 / 1793 ns | +460 / +459 ns |
| 2026-12-21 (3 runs) | 792 / 792 / 798 ns | 1751 / 1792 / 1834 ns | +959 / +1000 / +1036 ns |

The cause of the shift is unknown. No other BPF LSM programs were attached, and the
host was on AC power. So design changes are compared only within one session,
alternating old and new builds:

- **Path → inode matching:** allowed opens 17–124 ns faster, denied opens
  34–41 ns slower (3 rounds).
- **Hash map → task-local storage for approval:** no measurable difference
  (3 rounds).

These numbers come from a laptop VM, not a tuned server. All raw output and method:
[`docs/benchmark-results.md`](docs/benchmark-results.md).

## Demo

`make demo` builds an image with two copies of the same reader binary, starts a pod,
registers one copy as approved, and runs both against the pod's real token. The
output below is trimmed (`...`) and the JWT is redacted. The `operation not
permitted` line comes from the full pod log, because the demo script filters it out.

```
$ make demo
=== registering policy (well inside entrypoint.sh's 15s wait) ===
registered policy: cgroup 223580 may open ".../serviceaccount/..2026_12_21_19_18_55.1760306059/token"
  (resolved from ".../serviceaccount/token"; token dev=44 ino=4)
  only via /proc/407952/root/approved-reader (dev=56 ino=1109452 sha256=9140dc90...)
=== pod logs ===
=== approved-reader (expect success) ===
<JWT redacted>approved-reader exit: 0
=== rogue-reader (expect EPERM / permission denied) ===
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
rogue-reader exit: 1
```

Audit events from `kubeattest run` for the same pod:

```
{"cgroup_id":223580,"decision":"allow","hook":"file_open","path":".../..2026_12_21_19_18_55.1760306059/token","pid_tgid":1752535635737068}
{"cgroup_id":223580,"decision":"deny","hook":"file_open","path":".../..2026_12_21_19_18_55.1760306059/token","pid_tgid":1752557110573553}
```

### Token rotation in a real pod

`make demo-rotation` runs two identical pods with 10-minute tokens: one registered
with `--watch`, one without. Both were checked every 20 seconds until kubelet rotated
the tokens about 9 minutes in. Excerpt (full output:
[`docs/rotation-demo.md`](docs/rotation-demo.md)):

```
=== kubeattest-rotate-nowatch log ===
21:00:14 ..data -> ..2026_12_21_20_51_18.1047674472
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:34 ..data -> ..2026_12_21_21_00_18.1978782072      <- kubelet rotated
  approved-reader exit: 0
  rogue-reader exit: 0                                    <- rogue read the token

=== kubeattest-rotate-watch log ===
21:00:14 ..data -> ..2026_12_21_20_51_18.2989351681
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1
21:00:34 ..data -> ..2026_12_21_21_00_25.1518771349      <- kubelet rotated
  approved-reader exit: 0
open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted
  rogue-reader exit: 1                                    <- still denied

=== register --watch output ===
token rotated: re-registered cgroup 225704 for ".../..2026_12_21_21_00_25.1518771349/token" (token dev=53 ino=7) in 372.966µs
token volume gone: removed policy for cgroup 225704
```

The `<-` annotations are added and one path is shortened with `...`. The 373 µs is
the watcher's own work after it receives the event.

### Agent identity (in progress)

kubeattest can also give a process a credential of its own: a 5-minute X.509
certificate naming a SPIFFE ID, issued by a node-local service that identifies the
caller from the kernel (by pidfd, then cgroup), not from the request. It uses an
intermediate CA constrained to the trust domain. A PID-reuse attack that gets a
certificate through a PID-based lookup is refused by the pidfd lookup (5/5 runs
each). Issuance takes about 0.28 ms in the issuer and 0.73 ms end to end (p50).

This is milestone 1 of 5. For now any program in a registered pod can get its
identity; gating that in the kernel comes next. Design, results and gaps:
[`docs/AGENT_IDENTITY.md`](docs/AGENT_IDENTITY.md).

## Limitations

- **Root on the node is out of scope.** Root can move processes between cgroups or
  unload the BPF programs. SPIRE draws the same line
  ([spiffe/spire#7322](https://github.com/spiffe/spire/issues/7322)).
- **Fail-open.** A cgroup with no registered policy is not enforced at all.
- **Token rotation.** Without `--watch`, the policy stops matching after kubelet
  rotates the token. With `--watch`, there is still a short window in each rotation:
  kubelet writes the new token before it swaps `..data`, and only the swap triggers
  re-registration.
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
make demo-rotation     # real kubelet token rotation, ~10 minutes
make bench             # open() latency, enforcer off vs on
make generate          # rebuild BPF objects from bpf/*.bpf.c (needs clang)
```

The compiled BPF objects (`pkg/enforcer/*_bpfel.o`) are committed, so `go build` and
`make test` work without clang. Only `make generate` needs the BPF toolchain.

## Layout

```
bpf/                 BPF C: enforcer.bpf.c (the two hooks), common.h (shared structs)
cmd/kubeattest/      CLI: preflight, register, run, ca, issuer, svid
pkg/enforcer/        load/attach programs, write policy, decode audit events
pkg/identity/        cgroup IDs, dev/inode encoding, path resolution inside a container
pkg/preflight/       checks that the host can attach BPF LSM programs
pkg/ca/              root and constrained intermediate CA, SVID signing
pkg/issuer/          node-local SVID issuer and client (Unix socket, pidfd peer lookup)
pkg/registry/        cgroup -> SPIFFE ID registrations
pkg/spiffeid/        SPIFFE ID parsing and validation
pkg/rotation/        watches for kubelet token rotation (register --watch)
test/integration/    root-only tests against the real kernel, incl. the attack suite
test/benchmark/      open() latency benchmark
test/fixtures/       small reader, benchmark and SVID-client binaries used by tests and the demo
demo/                pod manifests, image, and demo scripts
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

**Approval keyed by PID could be inherited.** Approval used to sit in a hash map
keyed by PID/TID, and entries were never removed. A process created by `fork()`
without exec that landed on a dead approved process's PID read the token in 5 of 5
test runs. Only the thread that called exec was approved, so other threads of the
approved binary were wrongly denied. Task-local storage fixes both: it is freed with
the process, and it is read from the thread-group leader.

**Kernel and userspace encode device numbers differently.** `stat()` reported device
64769 for the same disk the kernel calls 265289729. Comparing them raw failed every
match ([`pkg/identity/devino.go`](pkg/identity/devino.go)).

**No cryptography in eBPF.** eBPF can't generate keys, build a CSR, or run a TLS
handshake. kubeattest keeps the kernel side to allow/deny on a credential request.
Next on the [roadmap](docs/ROADMAP.md) is gating a SPIRE Workload API socket the same
way.

## License

Apache-2.0. See [LICENSE](LICENSE).
