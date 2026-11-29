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

// proc_approved_map is keyed by pid_tgid and written only by check_exec,
// read only by check_file_open -- this is how "which binary is this task
// running" gets communicated between the two hooks without re-deriving it
// on every open().
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u64);
	__type(value, __u8);
} proc_approved_map SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 1 << 16);
} events SEC(".maps");

// paths_equal compares two NUL-terminated strings up to TOKEN_PATH_MAX bytes,
// stopping at the first mismatch or the first byte where both reach NUL
// together. It deliberately never looks past that shared NUL -- a prior
// version of this file instead memset() the comparison buffer and compared
// the full fixed-size region with memcmp, which failed in practice:
// bpf_d_path() only writes the resolved path plus its NUL, and clang's -O2
// optimizer eliminated the memset as a provably-redundant "dead store"
// before a call it couldn't see fully overwrites the buffer, leaving
// leftover bytes from whichever path an *earlier* file_open call on the
// same stack slot had resolved. Confirmed via bpf_printk against the real
// verifier/runtime, not assumed: path_buf[250..255] showed literal
// "CTYPE\0" garbage from a previous /usr/lib/locale/.../LC_CTYPE open.
// #pragma unroll keeps this verifier-legal (BPF has no general loop
// support); TOKEN_PATH_MAX iterations is comfortably inside this kernel's
// one-million-instruction verifier limit.
static __always_inline int paths_equal(const char *a, const char *b)
{
	int i;

#pragma unroll
	for (i = 0; i < TOKEN_PATH_MAX; i++) {
		if (a[i] != b[i])
			return 0;
		if (a[i] == '\0')
			return 1; // both terminated here with everything before it equal
	}
	return 1; // no mismatch found in TOKEN_PATH_MAX bytes; treat as equal
}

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

	pid_tgid = bpf_get_current_pid_tgid();
	bpf_map_update_elem(&proc_approved_map, &pid_tgid, &approved, BPF_ANY);

	emit_event(cgroup_id, pid_tgid, HOOK_EXEC,
		   approved ? DECISION_ALLOW : DECISION_DENY, NULL);

	return 0;
}

// check_file_open denies open() on the policy's token_path unless the calling
// task was tagged "approved" by check_exec. A cgroup with no policy, or an
// open() on any path other than the registered token_path, is untouched.
SEC("lsm/file_open")
int BPF_PROG(check_file_open, struct file *file)
{
	__u64 cgroup_id;
	__u64 pid_tgid;
	struct policy_value *policy;
	struct path *f_path;
	char path_buf[TOKEN_PATH_MAX];
	long path_len;
	__u8 *approved;

	cgroup_id = bpf_get_current_cgroup_id();
	policy = bpf_map_lookup_elem(&policy_map, &cgroup_id);
	if (!policy)
		return 0; // unregistered cgroup: fail-open

	// Take the address of the embedded f_path directly off the trusted
	// `file` context pointer. bpf_d_path requires its argument to retain
	// that "trusted pointer into a live kernel object" provenance; a
	// BPF_CORE_READ into a stack-local struct copy (the first version of
	// this code did that) loses it and the verifier rejects the call
	// ("R1 type=fp expected=ptr_, trusted_ptr_, rcu_ptr_") -- confirmed
	// against the real verifier on this kernel, not assumed.
	f_path = &file->f_path;

	// bpf_d_path, not the newer bpf_path_d_path kfunc: this kernel
	// (Ubuntu 6.8.0-147-generic) does not export bpf_path_d_path at all
	// (confirmed absent from /proc/kallsyms) -- bpf_d_path is the only
	// path-resolution helper actually available on this target.
	path_len = bpf_d_path(f_path, path_buf, sizeof(path_buf));
	if (path_len <= 0)
		return 0; // couldn't resolve a path; nothing to compare against

	// bpf_strncmp requires its second string argument to live in a
	// read-only map (it's built for comparing against compile-time
	// constants); policy->token_path is a runtime HASH map value, so
	// bpf_strncmp rejects it at verification time ("R3 does not point to
	// a readonly map" -- confirmed against the real verifier). paths_equal
	// (above) is this project's own NUL-stopping comparison instead.
	//
	// path_buf here is the fully-resolved real path bpf_d_path() reports --
	// for a Kubernetes projected service-account token, that's never the
	// stable manifest-level path (token -> ..data/token -> ..<timestamp>/
	// token is kubelet's "atomic writer" symlink farm). policy->token_path
	// must already be that same fully-resolved path, or this comparison
	// silently never matches anything -- see
	// pkg/identity/resolve.go:ResolveContainerPath, which exists
	// specifically because registering the literal manifest path failed
	// open for every access, confirmed against a real k3s cluster.
	if (!paths_equal(path_buf, policy->token_path))
		return 0; // not the token path this policy protects

	pid_tgid = bpf_get_current_pid_tgid();
	approved = bpf_map_lookup_elem(&proc_approved_map, &pid_tgid);

	if (approved && *approved) {
		emit_event(cgroup_id, pid_tgid, HOOK_FILE_OPEN, DECISION_ALLOW, path_buf);
		return 0;
	}

	emit_event(cgroup_id, pid_tgid, HOOK_FILE_OPEN, DECISION_DENY, path_buf);
	return -EPERM;
}
