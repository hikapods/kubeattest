# kubeattest

A Linux workload identity attestation system in Go and C. Uses eBPF and LSM hooks to
enforce, at the kernel level, which processes inside Kubernetes pods can request or use
cryptographic credentials.

## Status: v1 vertical slice working end-to-end

v1's credential target is the Kubernetes projected service-account-token file. Two LSM
hooks do the enforcing: `bprm_check_security` (exec-time binary identity) and
`file_open` (gate `open()` on the token path to only the policy-approved binary). Both
are verified against a real kernel and a real k3s cluster -- `make test-integration`
exercises them directly, and [`demo/run-demo.sh`](demo/run-demo.sh) runs the same
allow/deny behavior against an actual pod's projected token.

One finding worth calling out: `file_open`'s path comparison has to match
`bpf_d_path()`'s fully-*resolved* path, not the stable path a pod manifest names.
Kubernetes mounts a projected service-account token through kubelet's "atomic writer"
symlink farm (`token -> ..data/token -> ..<timestamp>/token`), so the path the kernel
actually reports at open time runs through that timestamped directory -- registering
the literal manifest path matched nothing and failed open for every access until
`kubeattest register` started resolving it first (see
[`pkg/identity/resolve.go`](pkg/identity/resolve.go)). Confirmed against a real k3s
pod, not assumed; a kubelet-triggered token rotation after registration is a related,
still-open limitation -- see [`docs/ROADMAP.md`](docs/ROADMAP.md).

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for what this does and does not
defend against (short version: it trusts the node and the kernel; it does not defend
against an attacker with root on the node), and [`docs/ROADMAP.md`](docs/ROADMAP.md)
for what's next.

## What it blocks, and what it doesn't

`TestAttackCases` (`test/integration/attack_test.go`) runs 8 cases against the real
hooks. 4 attacks were denied: a rogue binary, a byte-identical copy of the approved
binary at another path, a symlink to the token, and access via `/proc/<pid>/root`.
3 attacks succeeded and are documented as **known gaps**: a hardlink to the token,
reading after a kubelet-style token rotation, and a process in an unregistered cgroup
(v1 fails open). The last case is the allowed control. See the full table and caveats
in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#what-is-blocked).

## Demo transcript

`make demo` output from 2026-12-20, run in the Lima VM against k3s v1.37.2+k3s1 with
`kubeattest run` started beforehand. The BuildKit image-build lines are trimmed and
the real service-account JWT is redacted. Nothing else is changed.

```
$ make demo
./demo/run-demo.sh
=== building kubeattest ===
=== building demo image ===
[... BuildKit output trimmed ...]
Loaded image: docker.io/library/kubeattest-demo:dev
=== (re)creating demo pod ===
=== resolving the demo pod's container PID ===
container PID: 377917
=== registering policy (well inside entrypoint.sh's 15s wait) ===
registered policy: cgroup 214907 may open "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_20_23_51_49.3960364868/token" (resolved from "/var/run/secrets/kubernetes.io/serviceaccount/token") only via /proc/377917/root/approved-reader (dev=56 ino=1109452 sha256=9140dc905197a9a17e384f675f9fa1f00f1407b6a79766c8aec39dce42385d49)
=== waiting for the pod's demo sequence to finish ===
=== pod logs ===
=== approved-reader (expect success) ===
eyJhbGciOiJSUzI1NiIs<...JWT redacted...>approved-reader exit: 0
=== rogue-reader (expect EPERM / permission denied) ===
rogue-reader exit: 1
=== demo sequence complete; sleeping so the pod stays inspectable ===
```

(The approved reader prints the token with no trailing newline, so it runs into the
`exit:` line.) The `grep` in `run-demo.sh` hides the rogue reader's error. The full pod
log shows `open /var/run/secrets/kubernetes.io/serviceaccount/token: operation not
permitted`. The enforcer's audit stream for the same run, filtered to the pod's
cgroup:

```
{"cgroup_id":214907,"decision":"allow","hook":"exec","path":"","pid_tgid":1623536292971673}
{"cgroup_id":214907,"decision":"allow","hook":"file_open","path":"/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_20_23_51_49.3960364868/token","pid_tgid":1623536292971673}
{"cgroup_id":214907,"decision":"deny","hook":"exec","path":"","pid_tgid":1623557767808158}
{"cgroup_id":214907,"decision":"deny","hook":"file_open","path":"/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_20_23_51_49.3960364868/token","pid_tgid":1623557767808158}
```

## Overhead

`make bench` measures `open()`+`close()` latency on a token behind a kubelet-style
symlink farm on tmpfs: 20 repetitions × 20,000 timed opens per configuration, with
enforcer-off and enforcer-on runs alternating. Two identical runs were made. Their
p50 figures agree; their means do not, because outlier repetitions on the VM move
the mean. So quote p50.

| | Run 1 | Run 2 |
|---|---:|---:|
| Allowed open, p50 off -> on | 1334 -> 1876 ns (+40.6%) | 1291 -> 1874 ns (+45.2%) |
| Denied open, p50 off -> on | 1334 -> 1501 ns (+12.5%) | 1291 -> 1458 ns (+12.9%) |
| Allowed open, p99 off -> on | 4252 -> 5419 ns (+27.4%) | 3207 -> 5539 ns (+72.7%) |
| Allowed open, mean off -> on | 1966 -> 2173 ns (+10.5%) | 1406 -> 2202 ns (+56.7%) |

In absolute terms, the allowed-open overhead is roughly 0.54-0.58 µs (542 ns and 583 ns) per open of the
protected path at p50. Most of it is plausibly the `bpf_d_path()` plus the 256-byte
path comparison that runs only for registered cgroups, but that breakdown has not
been profiled. Environment: Linux 6.8.0-147-generic aarch64 (Ubuntu 24.04.5), Lima
2.3.0 `vz` VM with 4 vCPUs and 4 GiB, on an Apple M4 Mac (10 cores, 16 GiB). k3s was
running and nothing was pinned. These are numbers from a laptop VM, not a server
benchmark. Full output, including p99 and per-rep spread for every configuration:
[`docs/benchmark-results.md`](docs/benchmark-results.md).

## Why eBPF/LSM, and why not do cryptography there

A real company (Riptides) tried combining SPIFFE-style cryptographic workload identity
with synchronous in-kernel enforcement and had to abandon pure eBPF for a custom kernel
module -- eBPF cannot generate keypairs, build a CSR, or do a TLS handshake; no
workaround exists inside the verifier. kubeattest's kernel side only ever makes
ALLOW/DENY decisions on a credential *request* (an `open()` call); it never performs
cryptography. v1's protected "credential" is simply the real, already-signed
Kubernetes service-account JWT -- no SPIFFE SVID issuance yet. That stays as the
project's real differentiator for later: SPIRE-style identity issuance with the
*request* enforced via LSM-BPF, without dropping to a custom kernel module, appears to
be a genuinely unexplored combination.

## Building and testing

This project has a hard split between code that touches BPF (needs root, Linux, and a
kernel with BPF LSM active) and pure decision/data logic (testable anywhere, including
macOS). `go generate` (bpf2go, which compiles the C side) must run on Linux with clang
and kernel headers available -- but its output is committed to the repo: both the
generated `*_bpfel.go` / `*_bpfeb.go` wrapper files *and* the `*_bpfel.o` / `*_bpfeb.o`
compiled BPF object files they `//go:embed`. (Only the wrapper files being committed
isn't enough -- `go:embed` needs the actual object bytes present on disk at build time,
and there's no clang on macOS to produce them.) With both committed, plain `go build` /
`go test` for everything except the integration suite works on any machine with no
clang/libbpf present, including this project's Mac development host.

```bash
make test             # host-safe: pure Go logic, runs anywhere, no root needed
make test-integration  # real kernel, root required -- run inside the Lima VM only
make generate          # regenerate bpf2go output from bpf/*.bpf.c -- run inside the VM
make demo              # end-to-end demo against a local k3s cluster -- run inside the VM
make bench             # open() latency, enforcer off vs on -- run inside the VM
```

### Dev environment

BPF LSM needs a real Linux kernel with `CONFIG_BPF_LSM=y` *and* `bpf` present in the
active LSM list (`cat /sys/kernel/security/lsm`) -- not available on macOS. Development
happens in a [Lima](https://lima-vm.io/) Ubuntu 24.04 ARM64 VM; see
[`docs/DEV_ENVIRONMENT.md`](docs/DEV_ENVIRONMENT.md) for setup.

## License

Apache-2.0, see [LICENSE](LICENSE).
