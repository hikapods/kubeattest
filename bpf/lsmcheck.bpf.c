// SPDX-License-Identifier: Apache-2.0
//
// A trivial, always-allow LSM program used purely to detect whether this host
// actually supports loading and attaching BPF_PROG_TYPE_LSM programs. It
// reuses the real bprm_check_security hook name kubeattest's real enforcer
// uses (see bpf/enforcer.bpf.c), rather than some other LSM hook, so that
// `kubeattest preflight` passing means that specific hook -- not just LSM-BPF
// in general -- is actually attachable on this kernel.

#include "headers/vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

SEC("lsm/bprm_check_security")
int BPF_PROG(lsm_check_noop, struct linux_binprm *bprm, int ret)
{
	return ret; // always a no-op: preserve whatever decision came before us
}
