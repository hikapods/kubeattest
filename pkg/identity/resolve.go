package identity

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// maxSymlinkDepth bounds the resolution loop in ResolveContainerPath so a
// symlink cycle fails with a clear error instead of looping forever.
const maxSymlinkDepth = 40

// ResolveContainerPath resolves path's symlink chain exactly as pid's own
// mount namespace would see it -- not the host's naive view through
// /proc/<pid>/root, which Go's filepath.EvalSymlinks cannot walk correctly.
// /proc/<pid>/root is a "magic" procfs symlink: reading its target with
// readlink(2) literally returns "/", so a generic symlink resolver that
// textually substitutes that target loses track of which mount namespace
// it's walking and falls through to the HOST's root for every symlink
// after the first. A single syscall on a full "/proc/<pid>/root/..." path
// (stat, open) does not have this problem -- the kernel jumps into the
// task's root dentry internally rather than substituting a readlink()
// result -- so this function reproduces that behavior one path component
// at a time, re-prepending /proc/<pid>/root before resolving each symlink
// target so the walk never leaves that task's mount namespace.
//
// This exists because of a real, substantive finding, not a hypothetical:
// Kubernetes mounts a projected service-account token via an "atomic
// writer" symlink farm (token -> ..data/token -> ..<timestamp>/token), not
// a plain file. bpf_d_path() at file_open time reports the fully-resolved
// real path through the timestamped directory, never the stable path a
// pod manifest names -- registering policy against the literal symlink
// path silently never matched anything in bpf/enforcer.bpf.c's
// check_file_open, which fails open for every access to the token.
// Confirmed against a real k3s cluster serving a real projected token, not
// assumed -- see demo/run-demo.sh, which calls this before registering.
func ResolveContainerPath(pid int, path string) (string, error) {
	resolved, err := resolveUnderRoot(fmt.Sprintf("/proc/%d/root", pid), path)
	if err != nil {
		return "", fmt.Errorf("resolve %s inside pid %d's mount namespace: %w", path, pid, err)
	}
	return resolved, nil
}

// resolveUnderRoot holds ResolveContainerPath's actual walk, parameterized
// on root instead of a pid, so it's testable against an ordinary fixture
// directory on the host -- no /proc, no container, no root privilege.
func resolveUnderRoot(root, path string) (string, error) {
	current := filepath.Clean("/" + path)

	for depth := 0; ; depth++ {
		if depth >= maxSymlinkDepth {
			return "", fmt.Errorf("too many levels of symbolic links")
		}

		parts := strings.Split(strings.TrimPrefix(current, "/"), "/")
		built := ""
		resolved := false

		for i, part := range parts {
			built += "/" + part

			target, err := os.Readlink(root + built)
			if err != nil {
				continue // not a symlink (or doesn't exist) -- keep walking
			}

			next := target
			if !filepath.IsAbs(target) {
				next = filepath.Join(filepath.Dir(built), target)
			}
			if rest := strings.Join(parts[i+1:], "/"); rest != "" {
				next = filepath.Join(next, rest)
			}
			current = filepath.Clean(next)
			resolved = true
			break
		}

		if !resolved {
			return current, nil
		}
	}
}
