//go:build integration

package integration

import (
	"os/exec"
	"testing"
	"time"

	"github.com/hikapods/kubeattest/pkg/enforcer"
)

// TestExecHookTagsApprovedAndRogueBinaries exercises bpf/enforcer.bpf.c's
// check_exec in isolation: it registers one binary's (dev, ino) as approved
// for this test process's cgroup, then execs both that binary and a
// different one, and checks the exec-hook audit event each produces --
// not file-open behavior, which fileopen_gate_test.go covers separately.
func TestExecHookTagsApprovedAndRogueBinaries(t *testing.T) {
	requireRoot(t)

	e, err := enforcer.LoadAndAttach()
	if err != nil {
		t.Fatalf("LoadAndAttach: %v", err)
	}
	t.Cleanup(func() { e.Close() })

	approvedPath := buildFixture(t, "approved-reader")
	roguePath := buildFixture(t, "rogue-reader")
	tokenPath, _ := writeTokenFixture(t)

	cgroupID := mustOwnCgroupID(t)
	registerFixturePolicy(t, cgroupID, approvedPath, tokenPath)

	events := e.Events()

	expectExecDecision(t, events, approvedPath, tokenPath, enforcer.DecisionAllow)
	expectExecDecision(t, events, roguePath, tokenPath, enforcer.DecisionDeny)
}

// expectExecDecision execs binary (as a child of the test process, inside
// the same cgroup), waits for the exec-hook audit event check_exec emits
// for that exact child, and asserts its decision.
func expectExecDecision(t *testing.T, events <-chan enforcer.AuditEvent, binary, arg string, want uint8) {
	t.Helper()

	cmd := exec.Command(binary, arg)
	if err := cmd.Start(); err != nil {
		t.Fatalf("start %s: %v", binary, err)
	}
	wantPidTgid := pidTgid(cmd.Process.Pid)

	ev := waitForEvent(t, events, enforcer.HookExec, wantPidTgid, 5*time.Second)
	if ev.Decision != want {
		t.Errorf("%s: exec decision = %s, want %s", binary, enforcer.DecisionName(ev.Decision), enforcer.DecisionName(want))
	}
	if ev.CgroupID != mustOwnCgroupID(t) {
		t.Errorf("%s: exec event cgroup_id = %d, want %d (this test process's own cgroup)", binary, ev.CgroupID, mustOwnCgroupID(t))
	}

	// The child's own exit status isn't this test's concern -- v1's exec
	// hook never blocks exec itself (monitor-only, see docs/ROADMAP.md),
	// so both binaries run either way; fileopen_gate_test.go is what
	// asserts on whether the open() inside them actually succeeds.
	_ = cmd.Wait()
}
