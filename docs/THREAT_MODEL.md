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

## What is blocked

The table below is the output of `TestAttackCases` (`test/integration/attack_test.go`),
run against the real attached LSM hooks on the Lima dev VM (kernel 6.8.0-147-generic,
aarch64) on 2026-12-20. It is pasted unedited. To regenerate it:
`sudo env "PATH=$PATH" KUBEATTEST_ATTACK_REPORT=/tmp/attack-report.md go test -tags integration -run TestAttackCases ./test/integration/`.
A case's "Expected" is asserted, not just reported. If a KNOWN GAP is ever closed, or a
DENY starts letting the read through, the test fails until this table is updated.

**KNOWN GAP means the attack succeeded: the token was read.** These are limitations,
not blocks.

`check_file_open` identifies the token by `(dev, inode)`. It used to compare
`bpf_d_path()` against a registered path string, and under that version the hardlink
case below was a KNOWN GAP: the hardlink read the token, in a run of this same test.
Switching to inode matching turned it into a DENY. The other seven cases came out the
same under both versions.

| Attack | Expected | Actual (observed in kernel) | Matches |
|---|---|---|---|
| control: approved binary reads the token | ALLOW | token contents read | yes |
| rogue binary reads the token | DENY | open() denied with EPERM | yes |
| approved binary copied to another path | DENY | open() denied with EPERM | yes |
| symlink to the token | DENY | open() denied with EPERM | yes |
| hardlink to the token | DENY | open() denied with EPERM | yes |
| token opened via /proc/<pid>/root | DENY | open() denied with EPERM | yes |
| token read after kubelet-style rotation | KNOWN GAP | token contents read | yes |
| rogue binary in an unregistered cgroup (fail-open) | KNOWN GAP | token contents read | yes |

Totals (cases whose observed result matched): DENY=5, ALLOW=1, KNOWN GAP=2, of 8 cases.

Mechanism per case:

- **control: approved binary reads the token** -- exec hook tags the registered (dev, inode); file_open allows it
- **rogue binary reads the token** -- rogue binary's (dev, inode) does not match policy, so file_open returns -EPERM
- **approved binary copied to another path** -- a byte-identical copy is a new inode; identity is (dev, inode), not content
- **symlink to the token** -- open() follows the symlink to the token's own inode, which policy matches
- **hardlink to the token** -- a hardlink is a second name for the same inode; file_open matches the token by (dev, inode), so the alias is denied (was a KNOWN GAP under path matching)
- **token opened via /proc/<pid>/root** -- the magic link resolves to the same file, so the same inode is matched
- **token read after kubelet-style rotation** -- rotation writes the new token as a new file (new inode); the policy still names the old one, so nothing matches
- **rogue binary in an unregistered cgroup (fail-open)** -- policy_map has no entry for the caller's cgroup, so both hooks return 0 (v1 fail-open default)

### How the test conditions differ from a real pod

- These cases run against a fixture token in the test process's own cgroup on the VM,
  not inside a pod. The pod-level demo (`make demo`) covers only the rogue-binary case
  against a real projected token.
- **`/proc/<pid>/root`:** tested only from within the same mount namespace. A process
  in a different cgroup reaching in through `/proc/<pid>/root` (for example, from the
  node) is the unregistered-cgroup case, which fails open.
- **Rotation:** simulated with the same `..data` rename sequence kubelet's atomic writer
  uses, not with a real kubelet rotation.

### Inode matching: a stale policy can attach to a reused inode (observed)

A policy names the token by `(dev, inode)`. If that file is deleted while the policy
is still registered, and the filesystem hands the same inode number to a new file,
the policy now protects the new file. Processes in that cgroup other than the
approved binary get EPERM opening it. This is a false deny, not a bypass, and it
happened for real: the first integration run after the switch to inode matching
leaked each test's policy into the next test. On the VM's ext4 `/tmp`, the next
test's fixture files, and even a `go build` temp file, got the freed inode number
and became unopenable. The tests now unregister policy before deleting the token.

How much this matters in a pod is not measured. The `dev` must also match, so only
files on the token's own filesystem are affected, which is the pod's projected-volume
tmpfs. The demo pod's token was `ino=4` on that tmpfs. Whether tmpfs reuses inode
numbers the way ext4 does has not been checked. Token rotation deletes the old token
file, so a rotation followed by reuse of the old token's inode number is the scenario
to test.

The approved **binary** is identified the same way (this predates the switch), with
the opposite consequence. If the approved binary is deleted and its inode number is
reused by an attacker-controlled file on the same filesystem, that file would be
treated as approved. Untested.

### Not covered by any test (from reading the code, unverified)

- **Attacker runs the approved binary itself.** Identity is "which binary is running",
  not "who invoked it". A rogue process that can exec the approved binary with
  arguments of its choosing gets that binary's access. By design this would be allowed.
- **Stale `proc_approved_map` entries.** Entries are keyed by `pid_tgid` and are never
  removed when a process exits. If a new process inherits a recycled PID by `fork()`
  without exec'ing, it could inherit the old approval. Untested.
- **Multithreaded approved binaries.** Approval is recorded for the exec'ing thread's
  `pid_tgid` only. An `open()` from any other thread of the approved process would be
  denied (a false deny, not a bypass). The benchmark's worker pins itself to its main
  thread for this reason.

## Known v1 limitation: fail-open by default

A cgroup with no registered policy is **completely unenforced** -- both LSM hooks
return 0 (allow) immediately if `policy_map` has no entry for the calling task's
cgroup. This is a deliberate v1 availability choice (an unregistered workload should
keep working normally, not break), not a silent gap: default-deny is tracked as a
roadmap item (see [`ROADMAP.md`](ROADMAP.md)) for anyone who wants fail-closed behavior
instead.
