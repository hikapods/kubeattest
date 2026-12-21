//go:build integration

// Package integration is kubeattest's root-required, real-kernel test
// suite: it loads the actual BPF LSM programs and attaches them to
// bprm_check_security and file_open, so it needs a real Linux kernel with
// `bpf` active in /sys/kernel/security/lsm and CAP_BPF/CAP_PERFMON (in
// practice: root).
//
// It is deliberately excluded from plain `go build`/`go test ./...` by the
// integration build tag, and from GitHub-hosted CI -- see ci.yml's comment:
// GitHub's hosted runners are unlikely to have `bpf` in the active LSM
// list, and that's not something a workflow step can safely change. Run
// this locally via `make test-integration`, which shells into the Lima dev
// VM as root.
package integration

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"

	"github.com/hikapods/kubeattest/pkg/enforcer"
	"github.com/hikapods/kubeattest/pkg/identity"
)

// requireRoot skips the calling test instead of failing it when not running
// as root: the real LSM programs genuinely cannot load without CAP_BPF /
// CAP_PERFMON, so a non-root `go test ./test/integration/...` (e.g. a stray
// local run outside the VM) gets a clear skip reason rather than a
// confusing load error.
func requireRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("requires root to load and attach the real LSM programs")
	}
}

// buildFixture compiles test/fixtures/testbin/reader into a fresh binary at
// a unique path under t.TempDir(). Each call produces a physically distinct
// file -- even called twice for what ends up as identical source, so an
// "approved" and a "rogue" build of the exact same program still have
// different (dev, inode) identity, which is the only thing kubeattest's
// policy actually keys on. See reader/main.go's comment for why that's the
// point, not an oversight.
func buildFixture(t *testing.T, name string) string {
	t.Helper()
	return buildFixtureFrom(t, name, "reader")
}

// buildFixtureFrom is buildFixture for any program under test/fixtures/testbin.
func buildFixtureFrom(t *testing.T, name, program string) string {
	t.Helper()
	out := filepath.Join(t.TempDir(), name)
	cmd := exec.Command("go", "build", "-o", out, "../fixtures/testbin/"+program)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build fixture %q: %v\n%s", name, err, output)
	}
	return out
}

// writeTokenFixture creates a small file standing in for the credential
// kubeattest's policy protects (v1's real target is a Kubernetes projected
// service-account token; any readable file plays the same role here).
func writeTokenFixture(t *testing.T) (path string, content string) {
	t.Helper()
	content = "fixture-token-contents\n"
	path = filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write token fixture: %v", err)
	}
	return path, content
}

// mustOwnCgroupID resolves the test process's own cgroup ID -- the same
// identifier bpf_get_current_cgroup_id() returns for this process and any
// child it execs, since cgroup membership is inherited across exec/fork
// unless something explicitly moves the child to a different cgroup (this
// suite never does).
func mustOwnCgroupID(t *testing.T) uint64 {
	t.Helper()
	id, err := identity.CgroupIDForPID(os.Getpid())
	if err != nil {
		t.Fatalf("resolve own cgroup: %v", err)
	}
	return id
}

// registerFixturePolicy stats approvedBinary and tokenPath for their (dev,
// ino) identities and writes a policy_map entry naming approvedBinary the
// only binary allowed to open that token file within the test process's
// own cgroup.
//
// The entry is removed when t finishes. That matters for correctness, not
// just tidiness: the kernel matches the token by inode, and the fixture
// token is deleted with t's TempDir. On ext4 (/tmp in the dev VM) a freed
// inode number is reused almost immediately, so a leftover entry made the
// next test's unrelated files -- its own token fixture, even `go build`'s
// temp files -- unopenable by this (unapproved) test process. Observed for
// real when token matching switched from path to inode. t.Cleanup runs
// LIFO, and t.TempDir's cleanup was registered before this one, so the
// policy is removed before the token file is.
func registerFixturePolicy(t *testing.T, cgroupID uint64, approvedBinary, tokenPath string) {
	t.Helper()
	t.Cleanup(func() { unregisterPolicy(t, cgroupID) })
	dev, ino, err := identity.StatDevIno(approvedBinary)
	if err != nil {
		t.Fatalf("stat approved binary %q: %v", approvedBinary, err)
	}
	tokenDev, tokenIno, err := identity.StatDevIno(tokenPath)
	if err != nil {
		t.Fatalf("stat token %q: %v", tokenPath, err)
	}
	if err := enforcer.RegisterPolicy(cgroupID, enforcer.Policy{
		BinaryDev: dev,
		BinaryIno: ino,
		TokenDev:  tokenDev,
		TokenIno:  tokenIno,
		TokenPath: tokenPath,
	}); err != nil {
		t.Fatalf("RegisterPolicy: %v", err)
	}
}

// unregisterPolicy removes cgroupID's policy_map entry, so a test that
// registers policy for its own cgroup doesn't leave it behind in the pinned
// map for whatever runs in that cgroup next.
func unregisterPolicy(t *testing.T, cgroupID uint64) {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(enforcer.PinDir, "policy_map"), nil)
	if err != nil {
		t.Errorf("open pinned policy_map: %v", err)
		return
	}
	defer m.Close()
	if err := m.Delete(cgroupID); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
		t.Errorf("delete policy_map[%d]: %v", cgroupID, err)
	}
}

// hasPolicy reports whether policy_map currently has an entry for cgroupID.
func hasPolicy(t *testing.T, cgroupID uint64) bool {
	t.Helper()
	m, err := ebpf.LoadPinnedMap(filepath.Join(enforcer.PinDir, "policy_map"), nil)
	if err != nil {
		t.Fatalf("open pinned policy_map: %v", err)
	}
	defer m.Close()
	var v enforcer.PolicyValue
	err = m.Lookup(cgroupID, &v)
	if errors.Is(err, ebpf.ErrKeyNotExist) {
		return false
	}
	if err != nil {
		t.Fatalf("lookup policy_map[%d]: %v", cgroupID, err)
	}
	return true
}

// pidTgid computes the pid_tgid value bpf_get_current_pid_tgid() returns
// in-kernel for a freshly exec'd, not-yet-multithreaded process: tgid == pid
// for a process's initial thread, and the helper packs them as
// (tgid << 32) | pid -- see bpf/enforcer.bpf.c's use of the same helper.
func pidTgid(pid int) uint64 {
	return (uint64(pid) << 32) | uint64(pid)
}

// waitForEvent reads from events until it finds one matching hook and
// wantPidTgid, or fails the test after timeout. Audit events from unrelated
// processes already running on the box are expected background noise on a
// shared dev VM and must not cause a false match, hence filtering on both
// fields rather than just hook.
func waitForEvent(t *testing.T, events <-chan enforcer.AuditEvent, hook uint8, wantPidTgid uint64, timeout time.Duration) enforcer.AuditEvent {
	t.Helper()
	deadline := time.After(timeout)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				t.Fatalf("event stream closed while waiting for hook=%s pid_tgid=%d", enforcer.HookName(hook), wantPidTgid)
			}
			if ev.Hook == hook && ev.PidTgid == wantPidTgid {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for hook=%s pid_tgid=%d audit event", enforcer.HookName(hook), wantPidTgid)
		}
	}
}
