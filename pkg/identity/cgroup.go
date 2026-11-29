// Package identity resolves the kernel-visible identifiers kubeattest's LSM
// hooks key policy on (cgroup ID) back to real filesystem/process state the
// userspace side can reason about and register policy against.
package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// DefaultCgroupRoot is where cgroup v2's unified hierarchy is mounted on a
// standard systemd-managed Linux host (and inside the Lima VM's containerd/k3s
// setup -- see docs/DEV_ENVIRONMENT.md). CgroupIDForPID uses this by default;
// cgroupInode takes it as a parameter so tests can point it at a fixture
// directory instead of the real cgroupfs.
const DefaultCgroupRoot = "/sys/fs/cgroup"

// CgroupIDForPID resolves a process's cgroup v2 ID: the inode number of its
// cgroup directory under cgroupfs. This is the same identifier the BPF side
// reads via bpf_get_current_cgroup_id() at hook time (see bpf/enforcer.bpf.c),
// so a value returned here is directly usable as a policy_map key.
//
// This function itself needs a real /proc and a real cgroupfs, so it only runs
// for real on Linux -- but the two steps it's built from (parseCgroupV2Path,
// cgroupInode) are pure/fixture-testable and carry the actual logic; see
// cgroup_test.go.
func CgroupIDForPID(pid int) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/cgroup", pid))
	if err != nil {
		return 0, fmt.Errorf("read /proc/%d/cgroup: %w", pid, err)
	}
	relPath, err := parseCgroupV2Path(data)
	if err != nil {
		return 0, fmt.Errorf("pid %d: %w", pid, err)
	}
	return cgroupInode(DefaultCgroupRoot, relPath)
}

// parseCgroupV2Path extracts the cgroup v2 path from the raw contents of a
// /proc/<pid>/cgroup file. On a cgroup-v2-only host (cgroup v1 disabled --
// the default on Ubuntu 24.04 and what docs/DEV_ENVIRONMENT.md sets up), that
// file has exactly one line, in the form "0::<path>". A nonzero hierarchy ID
// (anything other than "0::") means this process is on a cgroup v1 controller
// line instead, which this project does not support -- kubeattest assumes
// cgroup v2 throughout (bpf_get_current_cgroup_id() is a v2-only kfunc), so
// that case is reported as an error rather than silently misresolved.
func parseCgroupV2Path(data []byte) (string, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	for _, line := range lines {
		if !strings.HasPrefix(line, "0::") {
			continue
		}
		path := strings.TrimPrefix(line, "0::")
		if path == "" {
			return "", fmt.Errorf("cgroup v2 line has an empty path: %q", line)
		}
		return path, nil
	}
	return "", fmt.Errorf("no cgroup v2 (\"0::\") line found in %d line(s); is this host on cgroup v1?", len(lines))
}

// cgroupInode returns the inode number of the cgroup directory at
// <cgroupRoot><relPath> -- for cgroup v2, that inode number *is* the cgroup
// ID bpf_get_current_cgroup_id() returns in-kernel. This is a well-known but
// non-obvious equivalence: cgroup v2 has no separate numeric ID field exposed
// to userspace the way v1's hierarchy IDs were; the kernel uses the cgroup
// directory's own kernfs inode number as its v2 identity, both for the BPF
// helper and for userspace tools like `bpftool cgroup`.
func cgroupInode(cgroupRoot, relPath string) (uint64, error) {
	full := filepath.Join(cgroupRoot, relPath)
	info, err := os.Stat(full)
	if err != nil {
		return 0, fmt.Errorf("stat cgroup path %q: %w", full, err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		// Not expected on Linux or Darwin, both of which populate this; kept
		// as an explicit error rather than a panic in case of an exotic GOOS.
		return 0, fmt.Errorf("stat_t unavailable for %q on this platform", full)
	}
	return stat.Ino, nil
}
