package identity

import (
	"os"
	"path/filepath"
	"testing"
)

// buildAtomicWriterFixture lays out a fixture tree reproducing exactly how
// Kubernetes mounts a projected service-account token (kubelet's "atomic
// writer" pattern): a timestamped real directory holding the actual file,
// a "..data" symlink pointing at it, and a stable-named symlink pointing
// through "..data" -- the same three-symlink chain this package exists to
// resolve correctly. root plays the role of /proc/<pid>/root.
func buildAtomicWriterFixture(t *testing.T) (root string) {
	t.Helper()
	root = t.TempDir()

	saDir := filepath.Join(root, "var/run/secrets/kubernetes.io/serviceaccount")
	timestampDir := filepath.Join(saDir, "..2026_11_29_02_06_58.1519941189")
	if err := os.MkdirAll(timestampDir, 0o755); err != nil {
		t.Fatalf("mkdir timestamp dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(timestampDir, "token"), []byte("fixture-token\n"), 0o644); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := os.Symlink("..2026_11_29_02_06_58.1519941189", filepath.Join(saDir, "..data")); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	if err := os.Symlink("..data/token", filepath.Join(saDir, "token")); err != nil {
		t.Fatalf("symlink token: %v", err)
	}
	return root
}

func TestResolveUnderRootFollowsAtomicWriterSymlinkFarm(t *testing.T) {
	root := buildAtomicWriterFixture(t)

	got, err := resolveUnderRoot(root, "/var/run/secrets/kubernetes.io/serviceaccount/token")
	if err != nil {
		t.Fatalf("resolveUnderRoot: %v", err)
	}
	want := "/var/run/secrets/kubernetes.io/serviceaccount/..2026_11_29_02_06_58.1519941189/token"
	if got != want {
		t.Errorf("resolveUnderRoot() = %q, want %q", got, want)
	}
}

func TestResolveUnderRootLeavesNonSymlinkPathUnchanged(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "etc"), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "etc", "hostname"), []byte("myhost\n"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}

	got, err := resolveUnderRoot(root, "/etc/hostname")
	if err != nil {
		t.Fatalf("resolveUnderRoot: %v", err)
	}
	if got != "/etc/hostname" {
		t.Errorf("resolveUnderRoot() = %q, want unchanged %q", got, "/etc/hostname")
	}
}

func TestResolveUnderRootRejectsSymlinkCycle(t *testing.T) {
	root := t.TempDir()
	if err := os.Symlink("b", filepath.Join(root, "a")); err != nil {
		t.Fatalf("symlink a->b: %v", err)
	}
	if err := os.Symlink("a", filepath.Join(root, "b")); err != nil {
		t.Fatalf("symlink b->a: %v", err)
	}

	if _, err := resolveUnderRoot(root, "/a"); err == nil {
		t.Error("resolveUnderRoot on a symlink cycle: want an error, got nil")
	}
}
