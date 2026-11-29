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
```

### Dev environment

BPF LSM needs a real Linux kernel with `CONFIG_BPF_LSM=y` *and* `bpf` present in the
active LSM list (`cat /sys/kernel/security/lsm`) -- not available on macOS. Development
happens in a [Lima](https://lima-vm.io/) Ubuntu 24.04 ARM64 VM; see
[`docs/DEV_ENVIRONMENT.md`](docs/DEV_ENVIRONMENT.md) for setup.

## License

Apache-2.0, see [LICENSE](LICENSE).
