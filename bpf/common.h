// SPDX-License-Identifier: Apache-2.0
//
// Struct layouts shared between the BPF C programs and their Go-side mirrors
// (pkg/enforcer/policy.go). Keep the two in sync by hand -- there is a unit test
// (pkg/enforcer/policy_test.go) that asserts the Go struct's encoded size matches
// these layouts exactly, so a drift here fails loudly instead of silently
// corrupting map values.

#ifndef KUBEATTEST_COMMON_H
#define KUBEATTEST_COMMON_H

// BPF C programs don't have access to the userspace errno.h; EPERM is always
// 1 on Linux, so it's safe to hardcode rather than pull in a minimal-libc
// dependency just for one constant.
#define EPERM 1

#define TOKEN_PATH_MAX 256

// policy_value is keyed by cgroup ID in policy_map. dev/ino identify the one
// binary allowed to open token_path for that cgroup -- this is the only check
// actually made in-kernel. sha256 is recorded for audit/reporting only: eBPF
// cannot hash file contents in-kernel (no bounded-loop-friendly SHA256 helper),
// so content-hash verification is inherently a userspace-time check, done once
// by `kubeattest register` when the policy is authored, not a live in-kernel
// re-hash on every exec.
struct policy_value {
	__u32 dev;
	__u64 ino;
	char token_path[TOKEN_PATH_MAX];
	__u8 sha256[32];
};

// proc_approved_map is keyed by pid_tgid. Written only by the exec hook
// (check_exec), read only by the file-open hook (check_file_open) -- this is
// how "which binary is this task running" gets communicated between the two
// hooks without re-deriving it on every open().
// 0 = not approved, 1 = approved. (A missing map entry is treated the same as 0.)

// hook identifiers recorded in audit events, so a consumer can tell which LSM
// hook produced a given event without needing a separate field per hook.
#define HOOK_EXEC 1
#define HOOK_FILE_OPEN 2

// decision values recorded in audit events.
#define DECISION_ALLOW 0
#define DECISION_DENY 1

// audit_event is written to the `events` ring buffer by both hooks, for every
// decision (not just denies) -- an ALLOW event for the policy-approved binary's
// exec and open is just as useful for debugging/demoing as a DENY event is.
struct audit_event {
	__u64 cgroup_id;
	__u64 pid_tgid;
	__u8 hook;     // HOOK_EXEC or HOOK_FILE_OPEN
	__u8 decision; // DECISION_ALLOW or DECISION_DENY
	char path[TOKEN_PATH_MAX];
};

#endif // KUBEATTEST_COMMON_H
