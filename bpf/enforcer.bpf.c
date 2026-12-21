// SPDX-License-Identifier: Apache-2.0
//
// kubeattest's v1 enforcement: two LSM hooks gating access to a single
// credential file (v1's target: the Kubernetes projected service-account
// token) based on which binary, by (dev, inode) identity, is running in a
// given cgroup.
//
// See docs/THREAT_MODEL.md for what this does and does not defend against,
// and the plan's build-order notes for why eBPF never touches cryptography
// here: it only ever returns an allow/deny decision on a credential *request*.

#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_tracing.h>

#include "common.h"

char LICENSE[] SEC("license") = "Dual BSD/GPL";

// policy_map is keyed by cgroup ID (the same identifier bpf_get_current_cgroup_id()
// returns, populated from userspace by `kubeattest register` -- see
// pkg/identity/register.go). A cgroup with no entry here is completely
// unenforced by both hooks below: this is a deliberate v1 fail-open choice,
// not an oversight -- see docs/THREAT_MODEL.md.
//
// Pinned by name (under the path pkg/enforcer/loader.go's MapOptions.PinPath
// sets): `kubeattest register` runs as a separate, short-lived process from
// the long-running `kubeattest run`, and needs to write into the *same* map
// instance the running enforcer's hooks actually read from -- without
// pinning, each process's own bpf2go load would create its own independent
// copy of this map, and policy written by `register` would never be seen by
// the hooks. See the real bug this fixes, noted in the commit that added it.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 1024);
	__type(key, __u64);
	__type(value, struct policy_value);
	__uint(pinning, LIBBPF_PIN_BY_NAME);
} policy_map SEC(".maps");

// task_approved is how check_exec tells check_file_open "this process is
// running the approved binary": 1 = approved, 0 or no storage = not. It is
// task-local storage, attached to the task_struct itself, so:
//
//   - it is freed when the task exits. The previous design, a hash map keyed
//     by pid_tgid, never removed entries, so a later process that landed on
//     a dead approved process's PID via fork() (no exec, so check_exec never
//     ran for it) inherited the approval and read the token. Reproduced in
//     test/integration/attack_test.go before this change.
//   - check_file_open reads it from the thread-group leader, so every thread
//     of the approved process is approved. With pid_tgid keys only the
//     thread that called exec was; an open() from any other thread was
//     denied (also reproduced in attack_test.go).
//   - there is no max_entries to fill up. The old map held 4096 entries and
//     never shrank, so long-running nodes would eventually stop recording
//     new approvals.
struct {
	__uint(type, BPF_MAP_TYPE_TASK_STORAGE);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, int);
	__type(value, __u8);
} task_approved SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} events SEC(".maps");

// path must be NULL (no path to record -- the exec hook's events) or a
// pointer to a buffer of exactly TOKEN_PATH_MAX bytes (the file-open hook's
// events, which always pass path_buf). A variable-length memcpy isn't
// liftable to BPF (the verifier needs a compile-time-known copy size), so
// this always copies the full fixed-size buffer rather than a runtime length.
static __always_inline void emit_event(__u64 cgroup_id, __u64 pid_tgid, __u8 hook,
					 __u8 decision, const char path[TOKEN_PATH_MAX])
{
	struct audit_event *e;

	e = bpf_ringbuf_reserve(&events, sizeof(*e), 0);
	if (!e)
		return; // ring buffer full; drop the event rather than block the hook

	e->cgroup_id = cgroup_id;
	e->pid_tgid = pid_tgid;
	e->hook = hook;
	e->decision = decision;
	if (path)
		__builtin_memcpy(e->path, path, TOKEN_PATH_MAX);
	else
		__builtin_memset(e->path, 0, TOKEN_PATH_MAX);

	bpf_ringbuf_submit(e, 0);
}

// check_exec tags whether the exec'ing binary matches the (dev, inode) this
// cgroup's policy names as approved. v1 is monitor-only here: it always
// returns 0 (never blocks exec itself), it only records the decision for
// check_file_open to read later. See docs/ROADMAP.md for a default-deny /
// hard-exec-denial mode as a documented, separate policy choice.
SEC("lsm/bprm_check_security")
int BPF_PROG(check_exec, struct linux_binprm *bprm, int ret)
{
	__u64 cgroup_id;
	__u64 pid_tgid;
	struct policy_value *policy;
	struct inode *inode;
	__u32 dev;
	__u64 ino;
	__u8 approved;
	__u8 *slot;

	if (ret != 0)
		return ret; // a prior LSM already denied this exec; don't override it

	cgroup_id = bpf_get_current_cgroup_id();
	policy = bpf_map_lookup_elem(&policy_map, &cgroup_id);
	if (!policy)
		return 0; // unregistered cgroup: fail-open, see docs/THREAT_MODEL.md

	inode = BPF_CORE_READ(bprm, file, f_inode);
	ino = BPF_CORE_READ(inode, i_ino);
	// i_sb->s_dev is the kernel's internal dev_t encoding (12-bit major,
	// 20-bit minor), not glibc's stat() encoding. policy->dev must already
	// be in this same encoding -- see pkg/identity/devino.go, which exists
	// specifically because comparing the two raw, un-converted encodings
	// silently failed every match (confirmed via bpf_printk against the
	// real running enforcer, not assumed).
	dev = BPF_CORE_READ(inode, i_sb, s_dev);

	approved = (dev == policy->dev && ino == policy->ino) ? 1 : 0;

	// Stored on the exec'ing task. If that is not the thread-group leader,
	// exec's de_thread() makes it the leader once the exec goes through,
	// which is where check_file_open looks.
	slot = bpf_task_storage_get(&task_approved, bpf_get_current_task_btf(), 0,
				    BPF_LOCAL_STORAGE_GET_F_CREATE);
	if (slot)
		*slot = approved;
	// If storage can't be allocated, nothing is recorded and file_open
	// treats the process as not approved: fails closed for this process.

	pid_tgid = bpf_get_current_pid_tgid();

	emit_event(cgroup_id, pid_tgid, HOOK_EXEC,
		   approved ? DECISION_ALLOW : DECISION_DENY, NULL);

	return 0;
}

// check_file_open denies open() of the policy's token file unless the
// calling task was tagged "approved" by check_exec. A cgroup with no policy,
// or an open() of any other file, is untouched.
//
// The token is identified by (dev, inode), not by path. A previous version
// compared bpf_d_path()'s resolved path against a registered path string,
// which (1) let a hardlink -- a different name for the same inode -- read
// the token, confirmed by test/integration/attack_test.go against this
// kernel, and (2) ran a d_path walk plus a 256-byte comparison on every
// open() in a registered cgroup. Comparing the inode closes (1) and turns
// (2) into two field reads.
//
// What inode matching does NOT fix: kubelet token rotation writes the new
// token into a new file (new inode), so a policy registered before rotation
// stops matching, exactly as the path-based version did. See docs/ROADMAP.md.
SEC("lsm/file_open")
int BPF_PROG(check_file_open, struct file *file)
{
	__u64 cgroup_id;
	__u64 pid_tgid;
	struct policy_value *policy;
	struct inode *inode;
	struct task_struct *leader;
	char path_buf[TOKEN_PATH_MAX];
	__u8 *approved;
	__u32 dev;
	__u64 ino;

	cgroup_id = bpf_get_current_cgroup_id();
	policy = bpf_map_lookup_elem(&policy_map, &cgroup_id);
	if (!policy)
		return 0; // unregistered cgroup: fail-open

	// Same kernel-internal dev_t encoding as check_exec's binary check;
	// policy->token_dev is converted to it at register time.
	inode = BPF_CORE_READ(file, f_inode);
	ino = BPF_CORE_READ(inode, i_ino);
	dev = BPF_CORE_READ(inode, i_sb, s_dev);
	if (ino != policy->token_ino || dev != policy->token_dev)
		return 0; // not the token file this policy protects

	pid_tgid = bpf_get_current_pid_tgid();
	// Look up approval on the thread-group leader, so it covers all threads.
	// No F_CREATE: a process check_exec never tagged has no storage, and
	// that means not approved.
	leader = bpf_get_current_task_btf()->group_leader;
	approved = leader ? bpf_task_storage_get(&task_approved, leader, 0, 0) : NULL;

	if (approved && *approved) {
		emit_event(cgroup_id, pid_tgid, HOOK_FILE_OPEN, DECISION_ALLOW, policy->token_path);
		return 0;
	}

	// Deny path only: record the name the caller actually used, so an alias
	// (hardlink, symlink target, /proc/<pid>/root/...) is visible in the
	// audit log. bpf_d_path needs the trusted `file` context pointer's own
	// embedded f_path (a stack copy loses that provenance and the verifier
	// rejects it). If it fails, fall back to the registered path.
	if (bpf_d_path(&file->f_path, path_buf, sizeof(path_buf)) > 0)
		emit_event(cgroup_id, pid_tgid, HOOK_FILE_OPEN, DECISION_DENY, path_buf);
	else
		emit_event(cgroup_id, pid_tgid, HOOK_FILE_OPEN, DECISION_DENY, policy->token_path);
	return -EPERM;
}
