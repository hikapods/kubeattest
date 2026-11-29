package identity

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// statInode extracts the inode number from a FileInfo the same way cgroupInode
// does, so the test can compare against a known-good value instead of a
// hardcoded number (inode numbers are filesystem-assigned, not predictable).
func statInode(t *testing.T, info os.FileInfo) uint64 {
	t.Helper()
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		t.Fatalf("Stat_t unavailable for %q on this platform", info.Name())
	}
	return stat.Ino
}

func TestParseCgroupV2Path(t *testing.T) {
	cases := []struct {
		name    string
		data    string
		want    string
		wantErr bool
	}{
		{
			name: "typical containerd cgroup v2 line",
			data: "0::/kubepods.slice/kubepods-pod1234.slice/cri-containerd-abcd.scope\n",
			want: "/kubepods.slice/kubepods-pod1234.slice/cri-containerd-abcd.scope",
		},
		{
			name: "root cgroup",
			data: "0::/\n",
			want: "/",
		},
		{
			name:    "cgroup v1 only, no v2 line",
			data:    "4:memory:/foo\n3:pids:/foo\n",
			wantErr: true,
		},
		{
			name:    "empty path after prefix",
			data:    "0::\n",
			wantErr: true,
		},
		{
			name:    "empty file",
			data:    "",
			wantErr: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := parseCgroupV2Path([]byte(tc.data))
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected an error, got path %q", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestCgroupInodeMatchesRealInode(t *testing.T) {
	// cgroupInode is exercised here against a plain fixture directory, not a
	// real cgroupfs mount -- the function only cares about resolving a path
	// to its inode number, which is true of any directory on any filesystem.
	// This is what makes it testable on macOS even though real cgroup v2
	// resolution only makes sense on Linux.
	root := t.TempDir()
	relPath := "/kubepods.slice/cri-containerd-abcd.scope"
	full := filepath.Join(root, relPath)
	if err := os.MkdirAll(full, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}

	want, err := os.Stat(full)
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}

	got, err := cgroupInode(root, relPath)
	if err != nil {
		t.Fatalf("cgroupInode: %v", err)
	}

	// Compare against the inode a direct os.Stat reports, rather than a
	// hardcoded number -- inode numbers are filesystem-assigned and not
	// predictable across machines/runs.
	wantStat := statInode(t, want)
	if got != wantStat {
		t.Errorf("cgroupInode() = %d, want %d (from a direct os.Stat)", got, wantStat)
	}
	if got == 0 {
		t.Error("cgroupInode() = 0, which is never a real inode number -- looks like Stat_t extraction silently failed")
	}
}

func TestCgroupInodeErrorsOnMissingPath(t *testing.T) {
	root := t.TempDir()
	if _, err := cgroupInode(root, "/does/not/exist"); err == nil {
		t.Fatal("expected an error for a nonexistent cgroup path, got nil")
	}
}
