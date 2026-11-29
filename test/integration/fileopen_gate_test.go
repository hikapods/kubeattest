//go:build integration

package integration

import (
	"os/exec"
	"testing"

	"github.com/hikapods/kubeattest/pkg/enforcer"
)

// TestFileOpenHookEnforcesRegisteredPolicy exercises bpf/enforcer.bpf.c's
// check_file_open end-to-end: a binary registered as approved for this
// process's cgroup must be able to read the protected path, and a
// different binary must get a real EPERM from the kernel -- checked via
// actual process exit codes and stdout, not audit events (exec_gate_test.go
// covers the audit-event side of check_exec separately).
func TestFileOpenHookEnforcesRegisteredPolicy(t *testing.T) {
	requireRoot(t)

	e, err := enforcer.LoadAndAttach()
	if err != nil {
		t.Fatalf("LoadAndAttach: %v", err)
	}
	t.Cleanup(func() { e.Close() })

	approvedPath := buildFixture(t, "approved-reader")
	roguePath := buildFixture(t, "rogue-reader")
	tokenPath, wantContent := writeTokenFixture(t)

	cgroupID := mustOwnCgroupID(t)
	registerFixturePolicy(t, cgroupID, approvedPath, tokenPath)

	out, err := exec.Command(approvedPath, tokenPath).CombinedOutput()
	if err != nil {
		t.Errorf("approved-reader on its registered token path: got error %v, output %q, want success", err, out)
	} else if string(out) != wantContent {
		t.Errorf("approved-reader output = %q, want %q", out, wantContent)
	}

	out, err = exec.Command(roguePath, tokenPath).CombinedOutput()
	if err == nil {
		t.Errorf("rogue-reader on the same registered token path: want an error (EPERM from check_file_open), got success with output %q", out)
	} else {
		t.Logf("rogue-reader correctly denied: %v, output %q", err, out)
	}
}
