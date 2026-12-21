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

Two findings worth calling out, both confirmed against a real kernel, not assumed:

- **The token isn't where the manifest says.** Kubernetes mounts a projected
  service-account token through kubelet's "atomic writer" symlink farm
  (`token -> ..data/token -> ..<timestamp>/token`). When `file_open` compared paths,
  registering the literal manifest path matched nothing and failed open for every
  access, until `kubeattest register` started resolving the real file first (see
  [`pkg/identity/resolve.go`](pkg/identity/resolve.go)). Confirmed against a real k3s
  pod.
- **Path matching missed hardlinks.** Even with the right path, a hardlink (a second
  name for the same inode) read the token, as shown by
  [`test/integration/attack_test.go`](test/integration/attack_test.go).
  `file_open` now matches the token by `(dev, inode)`, which turned that case into a
  DENY and made allowed opens about 100 ns cheaper (see
  [Overhead](#overhead)). Inode matching has a trade-off of its own: a stale policy can
  attach to a reused inode number. This was observed in the test suite and is
  written up in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md).

A kubelet-triggered token rotation after registration is still an open limitation
under either matching scheme -- see [`docs/ROADMAP.md`](docs/ROADMAP.md).

See [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) for what this does and does not
defend against (short version: it trusts the node and the kernel; it does not defend
against an attacker with root on the node), and [`docs/ROADMAP.md`](docs/ROADMAP.md)
for what's next.

## What it blocks, and what it doesn't

`TestAttackCases` (`test/integration/attack_test.go`) runs 8 cases against the real
hooks. 5 attacks were denied: a rogue binary, a byte-identical copy of the approved
binary at another path, a symlink to the token, a hardlink to the token, and access
via `/proc/<pid>/root`. 2 attacks succeeded and are documented as **known gaps**:
reading after a kubelet-style token rotation, and a process in an unregistered
cgroup (v1 fails open). The last case is the allowed control. See the full table and
caveats in [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md#what-is-blocked).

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
container PID: 387601
=== registering policy (well inside entrypoint.sh's 15s wait) ===
registered policy: cgroup 217091 may open "/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_02_58_19.1673262224/token" (resolved from "/var/run/secrets/kubernetes.io/serviceaccount/token"; token dev=44 ino=4) only via /proc/387601/root/approved-reader (dev=56 ino=1109452 sha256=9140dc905197a9a17e384f675f9fa1f00f1407b6a79766c8aec39dce42385d49)
=== waiting for the pod's demo sequence to finish ===
=== pod logs ===
=== approved-reader (expect success) ===
<JWT redacted>approved-reader exit: 0
=== rogue-reader (expect EPERM / permission denied) ===
rogue-reader exit: 1
=== demo sequence complete; sleeping so the pod stays inspectable ===
```

(The approved reader prints the token with no trailing newline, so it runs into the
`exit:` line. The token directory's timestamp is kubelet's, in UTC.) The `grep` in
`run-demo.sh` hides the rogue reader's error. The full pod log shows `open
/var/run/secrets/kubernetes.io/serviceaccount/token: operation not permitted`. The
enforcer's `file_open` audit events for the same run:

```
{"cgroup_id":217091,"decision":"allow","hook":"file_open","path":"/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_02_58_19.1673262224/token","pid_tgid":1665154526079603}
{"cgroup_id":217091,"decision":"deny","hook":"file_open","path":"/var/run/secrets/kubernetes.io/serviceaccount/..2026_12_21_02_58_19.1673262224/token","pid_tgid":1665176000916088}
```

On ALLOW the event's `path` is the registered path. On DENY it is whatever name the
caller actually opened, from `bpf_d_path()`, so an alias such as a hardlink shows up as
itself.

## Overhead

`make bench` measures `open()`+`close()` latency on a token behind a kubelet-style
symlink farm on tmpfs: 20 repetitions × 20,000 timed opens per configuration, with
enforcer-off and enforcer-on runs alternating. Below are four runs made back-to-back
in one session: two of the current inode-matching build, and two of the previous
path-matching build (commit `47df3a9`) for comparison. All figures are p50.

| | Inode run 1 | Inode run 2 | Path run 1 | Path run 2 |
|---|---:|---:|---:|---:|
| Allowed open, added latency | +460 ns (+34.4%) | +459 ns (+34.4%) | +570 ns (+43.7%) | +546 ns (+40.8%) |
| Denied open, added latency | +167 ns (+12.5%) | +127 ns (+9.5%) | +153 ns (+11.7%) | +168 ns (+12.6%) |

The baseline (enforcer off) p50 is about 1.3 µs in every run. Under inode matching the
means agree with p50 (+37.7% and +40.2% on allowed opens) and the per-rep spread is
small. In an earlier session, the mean of a path-matching run swung between +10.5% and
+56.7%. That's why the tables lead with p50.

Where the remaining ~460 ns goes has not been profiled. Opens of *other* files in a
registered cgroup aren't measured either. They no longer pay for a `bpf_d_path()`
walk, but no benchmark covers them yet. Environment: Linux 6.8.0-147-generic aarch64
(Ubuntu 24.04.5), Lima 2.3.0 `vz` VM with 4 vCPUs and 4 GiB, on an Apple M4 Mac
(10 cores, 16 GiB). k3s was running and nothing was pinned. These are numbers from a
laptop VM, not a server benchmark. Full output for every run:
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
