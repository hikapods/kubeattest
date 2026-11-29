# Threat model

kubeattest trusts the node and the kernel. It is **not** designed to resist an attacker
who already has root on the node.

## Why this boundary, not a tighter one

Workload identity resolution in this project (and in every comparable project surveyed
-- KubeArmor, SPIRE) ultimately rests on a kernel-visible identifier: a cgroup ID, read
via `bpf_get_current_cgroup_id()`. That identifier is forgeable by anyone with enough
node privilege to rewrite cgroup membership (e.g. `cgroup.procs`). This is not a bug in
kubeattest's design -- it's a limitation of the whole architectural family.

SPIRE's own maintainers hit exactly this problem: a node-root attacker can forge
another workload's identity and steal its SVID, demonstrated in practice with a public
proof-of-concept tool ("spooffe") against real clusters
([spiffe/spire#7322](https://github.com/spiffe/spire/issues/7322)). They considered
mitigations (PID-namespace-nesting checks) and rejected them as insufficient --
bypassable via `nsenter`, `unshare -p -f`, or direct `ptrace` against the victim. They
narrowed their documented guarantee to exclude node-root compromise rather than
"fixing" it, because there is no clean fix within this identity model.

kubeattest adopts the same scope boundary. Claiming otherwise would be dishonest about
what cgroup-derived identity can actually guarantee.

## In scope

An unprivileged, or compromised-but-non-root, process inside a pod attempting to open a
credential file (v1: the projected service-account-token) that it is not the
policy-designated binary for. kubeattest's two LSM hooks (`bprm_check_security` for
exec-time binary identity, `file_open` for the token path) are designed to catch
exactly this: a process other than the one explicitly registered for a given workload
trying to read its credential.

## Out of scope

- An attacker with root on the node, who can forge cgroup membership, unload/bypass the
  BPF programs (if not otherwise prevented by node policy), or read the token directly
  from the underlying tmpfs.
- Cryptographic operations of any kind happening inside the kernel. kubeattest's
  eBPF/LSM layer only ever returns an allow/deny decision; it never generates keys,
  builds CSRs, or performs a handshake. (See the README for why: this is a hard limit
  of what eBPF can do, not a design choice to relax later.)
- Defense against a kernel compromise, a compromised container runtime, or a malicious
  node itself.

## Known v1 limitation: fail-open by default

A cgroup with no registered policy is **completely unenforced** -- both LSM hooks
return 0 (allow) immediately if `policy_map` has no entry for the calling task's
cgroup. This is a deliberate v1 availability choice (an unregistered workload should
keep working normally, not break), not a silent gap: default-deny is tracked as a
roadmap item (see [`ROADMAP.md`](ROADMAP.md)) for anyone who wants fail-closed behavior
instead.
