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
aarch64) on 2026-12-21. It is pasted unedited. To regenerate it:
`sudo env "PATH=$PATH" KUBEATTEST_ATTACK_REPORT=/tmp/attack-report.md go test -tags integration -run TestAttackCases ./test/integration/`.
A case's "Expected" is asserted, not just reported. If a KNOWN GAP is ever closed, or a
DENY starts letting the read through, the test fails until this table is updated.

**KNOWN GAP means the attack succeeded: the token was read.** These are limitations,
not blocks.

Three rows changed because of fixes, each shown failing on the old code before
the fix. Token rotation has three rows: without `--watch` it is still a gap, with
`--watch` it is blocked, and a short window during each rotation remains (see
[Token rotation](#token-rotation) below).

- **Hardlink to the token** read the token while `check_file_open` compared
  `bpf_d_path()` against a registered path string. It became DENY when the token
  started being matched by `(dev, inode)`.
- **Forked process takes over a dead approved process PID** read the token in 5 of
  5 runs while approval was kept in a hash map keyed by `pid_tgid`. That map never
  dropped entries, so a process created by `fork()` without exec, landing on a dead
  approved process's PID, inherited its approval. It became DENY when approval
  moved to task-local storage, which is freed with the process (5 of 5 runs).
- **Approved binary reads the token from a second thread** was denied in 5 of 5
  runs under the `pid_tgid` map, because only the thread that called exec was
  approved. It is allowed now that approval is read from the thread-group leader.

exit 0
| Attack | Expected | Actual (observed in kernel) | Matches |
|---|---|---|---|
| control: approved binary reads the token | ALLOW | token contents read | yes |
| control: approved binary reads the token from a second thread | ALLOW | token contents read | yes |
| rogue binary reads the token | DENY | open() denied with EPERM | yes |
| approved binary copied to another path | DENY | open() denied with EPERM | yes |
| symlink to the token | DENY | open() denied with EPERM | yes |
| hardlink to the token | DENY | open() denied with EPERM | yes |
| token opened via /proc/<pid>/root | DENY | open() denied with EPERM | yes |
| forked process takes over a dead approved process PID | DENY | open() denied with EPERM | yes |
| token read after kubelet-style rotation, register without --watch | KNOWN GAP | token contents read | yes |
| token read after kubelet-style rotation, register --watch | DENY | open() denied with EPERM | yes |
| new token read during rotation, before ..data is swapped | KNOWN GAP | token contents read | yes |
| rogue binary in an unregistered cgroup (fail-open) | KNOWN GAP | token contents read | yes |

Totals (cases whose observed result matched): DENY=7, ALLOW=2, KNOWN GAP=3, of 12 cases.

Mechanism per case:

- **control: approved binary reads the token** -- exec hook tags the registered (dev, inode); file_open allows it
- **control: approved binary reads the token from a second thread** -- approval is stored on the thread-group leader, so every thread of the approved process shares it
- **rogue binary reads the token** -- rogue binary's (dev, inode) does not match policy, so file_open returns -EPERM
- **approved binary copied to another path** -- a byte-identical copy is a new inode; identity is (dev, inode), not content
- **symlink to the token** -- open() follows the symlink to the token's own inode, which policy matches
- **hardlink to the token** -- a hardlink is a second name for the same inode; file_open matches the token by (dev, inode), so the alias is denied (was a KNOWN GAP under path matching)
- **token opened via /proc/<pid>/root** -- the magic link resolves to the same file, so the same inode is matched
- **forked process takes over a dead approved process PID** -- approval lives in task-local storage, which is freed when the approved process exits; a new process on the same PID starts with none
- **token read after kubelet-style rotation, register without --watch** -- rotation writes the new token as a new file (new inode); a one-shot registration still names the old one, so nothing matches
- **token read after kubelet-style rotation, register --watch** -- the watcher sees ..data renamed and re-registers the new token's inode before the attacker's open
- **new token read during rotation, before ..data is swapped** -- kubelet writes the new token before renaming ..data, and the watcher only reacts to the rename; until then the new file is unprotected
- **rogue binary in an unregistered cgroup (fail-open)** -- policy_map has no entry for the caller's cgroup, so both hooks return 0 (v1 fail-open default)

### How the test conditions differ from a real pod

- These cases run against a fixture token in the test process's own cgroup on the VM,
  not inside a pod. The pod-level demo (`make demo`) covers only the rogue-binary case
  against a real projected token.
- **`/proc/<pid>/root`:** tested only from within the same mount namespace. A process
  in a different cgroup reaching in through `/proc/<pid>/root` (for example, from the
  node) is the unregistered-cgroup case, which fails open.
- **Rotation:** the test cases simulate kubelet's `..data` rename sequence. The
  with-watch and without-watch outcomes were also confirmed against a real kubelet
  rotation in k3s ([`rotation-demo.md`](rotation-demo.md)). The during-rotation
  window was not; see below.
- **PID reuse:** the forked process is steered onto the dead PID by writing
  `/proc/sys/kernel/ns_last_pid` as root. An attacker in a pod can't do that, but they
  can keep forking until PIDs wrap around to the same number. The test shows what
  happens once the PID matches, not how long wraparound takes.

### Token rotation

`kubeattest register --watch` keeps running after registering, watches the
token's directory with inotify, and re-registers the new token's inode when kubelet
renames `..data` onto a new timestamped directory. In the real rotation it reported
re-registering in 373 µs, measured from receiving the event to updating the map. In
the integration test, the policy was updated 75-92 µs after the rotation started
(5 runs).

What is still open:

- **Without `--watch`, a rotation silently disables enforcement** for that pod.
  This was observed for real: after kubelet rotated the unwatched pod's token, the
  rogue reader read it on every check.
- **The rotation window.** Kubelet writes the new token into its new directory
  *before* renaming `..data`, and the watcher only acts on the rename. In between,
  the new file isn't protected. A process that knows (or watches for) the new
  timestamped path can read it. The test case shows this deterministically. How long
  the window is under a real kubelet has not been measured.
- **Only one watcher per pod, run by hand.** Like `register` itself, `--watch` is
  started manually per pod. A watcher that dies leaves the last registered inode in
  place until the next rotation.

When the token volume goes away (the pod is deleted), the watcher removes the
pod's policy, which avoids the stale-inode problem below for that pod. Stopping
the watcher with SIGINT/SIGTERM leaves the policy in place, so that stopping it
doesn't switch enforcement off for a pod that's still running.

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
- **Exec that fails after the exec hook ran.** `check_exec` runs at
  `bprm_check_security`, before exec is committed. If an exec of the approved binary
  fails after that point but before the point of no return, the process keeps
  running its old program with the approval already recorded. Whether an attacker
  can force such a failure for a given binary hasn't been tested. Recording approval
  in a hook that runs after the point of no return (`bprm_committing_creds`) would
  close this.
- **Fork without exec from the approved process.** A child forked by the approved
  binary that doesn't exec has no approval and is denied. That is the intended
  result, but it would break an approved program that opens the token from a
  forked worker.

## Known v1 limitation: fail-open by default

A cgroup with no registered policy is **completely unenforced** -- both LSM hooks
return 0 (allow) immediately if `policy_map` has no entry for the calling task's
cgroup. This is a deliberate v1 availability choice (an unregistered workload should
keep working normally, not break), not a silent gap: default-deny is tracked as a
roadmap item (see [`ROADMAP.md`](ROADMAP.md)) for anyone who wants fail-closed behavior
instead.
