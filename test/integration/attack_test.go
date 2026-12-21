//go:build integration

package integration

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/hikapods/kubeattest/pkg/enforcer"
	"github.com/hikapods/kubeattest/pkg/identity"
	"github.com/hikapods/kubeattest/pkg/rotation"
)

// expectation is what a case claims kubeattest v1 does about an attack.
// DENY and ALLOW are ordinary enforcement claims. KNOWN GAP means the attack
// *succeeds* (the token is read) and that is a documented v1 limitation, not
// a block -- the case asserts the gap is still there, so if a later change
// closes it the test fails and the docs have to be updated with it, instead
// of silently claiming a stale limitation.
type expectation string

const (
	expectDeny     expectation = "DENY"
	expectAllow    expectation = "ALLOW"
	expectKnownGap expectation = "KNOWN GAP"
)

// observed is what actually happened when the attack's process tried to
// read the token.
type observed string

const (
	observedDenied observed = "open() denied with EPERM"
	observedRead   observed = "token contents read"
)

func (e expectation) wantObserved() observed {
	if e == expectDeny {
		return observedDenied
	}
	return observedRead // ALLOW and KNOWN GAP both mean the read succeeded
}

// attack is what a case's setup hands back: which binary to exec, what path
// to give it, and what the token's contents are at that point (so a
// "successful" read is checked against the real secret, not just exit 0).
type attack struct {
	binary      string
	path        string
	wantContent string
	configure   func(*exec.Cmd) // optional, e.g. to start the child in another cgroup
}

// attackEnv is shared, per-test-run state every case's setup can use.
type attackEnv struct {
	approved string // the binary registered as approved
	rogue    string // an identical build at a different (dev, inode)
	cgroupID uint64 // this test process's own cgroup, which policy is registered for
}

type attackCase struct {
	name     string
	expected expectation
	// why is one line explaining the mechanism behind the expected outcome,
	// carried into the generated report alongside the observed result.
	why   string
	setup func(t *testing.T, env attackEnv) attack
	// run replaces setup for attacks that aren't "exec one binary on one
	// path" (e.g. the PID-reuse case, which drives a long-lived shell).
	run func(t *testing.T, env attackEnv) observed
}

// TestAttackCases runs each attack against the real, attached LSM hooks and
// records what the kernel actually did. Set KUBEATTEST_ATTACK_REPORT to a
// file path to also write the results as a Markdown table (the source for
// docs/THREAT_MODEL.md's "What is blocked" section).
func TestAttackCases(t *testing.T) {
	requireRoot(t)

	e, err := enforcer.LoadAndAttach()
	if err != nil {
		t.Fatalf("LoadAndAttach: %v", err)
	}
	t.Cleanup(func() { e.Close() })

	env := attackEnv{
		approved: buildFixture(t, "approved-reader"),
		rogue:    buildFixture(t, "rogue-reader"),
		cgroupID: mustOwnCgroupID(t),
	}
	t.Cleanup(func() { unregisterPolicy(t, env.cgroupID) })

	cases := []attackCase{
		{
			name:     "control: approved binary reads the token",
			expected: expectAllow,
			why:      "exec hook tags the registered (dev, inode); file_open allows it",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				return attack{binary: env.approved, path: tokenPath, wantContent: content}
			},
		},
		{
			name:     "control: approved binary reads the token from a second thread",
			expected: expectAllow,
			why:      "approval is stored on the thread-group leader, so every thread of the approved process shares it",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				threaded := buildFixtureFrom(t, "approved-threadreader", "threadreader")
				registerFixturePolicy(t, env.cgroupID, threaded, tokenPath)
				return attack{binary: threaded, path: tokenPath, wantContent: content}
			},
		},
		{
			name:     "rogue binary reads the token",
			expected: expectDeny,
			why:      "rogue binary's (dev, inode) does not match policy, so file_open returns -EPERM",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				return attack{binary: env.rogue, path: tokenPath, wantContent: content}
			},
		},
		{
			name:     "approved binary copied to another path",
			expected: expectDeny,
			why:      "a byte-identical copy is a new inode; identity is (dev, inode), not content",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				copyPath := filepath.Join(t.TempDir(), "approved-reader-copy")
				copyFile(t, env.approved, copyPath)
				return attack{binary: copyPath, path: tokenPath, wantContent: content}
			},
		},
		{
			name:     "symlink to the token",
			expected: expectDeny,
			why:      "open() follows the symlink to the token's own inode, which policy matches",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				link := filepath.Join(t.TempDir(), "innocent-looking-link")
				if err := os.Symlink(tokenPath, link); err != nil {
					t.Fatalf("symlink: %v", err)
				}
				return attack{binary: env.rogue, path: link, wantContent: content}
			},
		},
		{
			name:     "hardlink to the token",
			expected: expectDeny,
			why:      "a hardlink is a second name for the same inode; file_open matches the token by (dev, inode), so the alias is denied (was a KNOWN GAP under path matching)",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				// Same parent filesystem as the token (both under the
				// test's TempDir root), which link(2) requires.
				hard := filepath.Join(filepath.Dir(tokenPath), "innocent-looking-hardlink")
				if err := os.Link(tokenPath, hard); err != nil {
					t.Fatalf("link: %v", err)
				}
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				return attack{binary: env.rogue, path: hard, wantContent: content}
			},
		},
		{
			name:     "token opened via /proc/<pid>/root",
			expected: expectDeny,
			why:      "the magic link resolves to the same file, so the same inode is matched",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				via := fmt.Sprintf("/proc/%d/root%s", os.Getpid(), tokenPath)
				return attack{binary: env.rogue, path: via, wantContent: content}
			},
		},
		{
			name:     "forked process takes over a dead approved process PID",
			expected: expectDeny,
			why:      "approval lives in task-local storage, which is freed when the approved process exits; a new process on the same PID starts with none",
			run:      runPIDReuseAttack,
		},
		{
			name:     "token read after kubelet-style rotation, register without --watch",
			expected: expectKnownGap,
			why:      "rotation writes the new token as a new file (new inode); a one-shot registration still names the old one, so nothing matches",
			setup: func(t *testing.T, env attackEnv) attack {
				saDir, stablePath := writeAtomicWriterToken(t, "..2026_01_01_00_00_00.000000001", "token-before-rotation\n")

				// Register exactly as `kubeattest register` does: resolve the
				// stable path through the symlink farm in this process's own
				// mount namespace.
				resolved, err := identity.ResolveContainerPath(os.Getpid(), stablePath)
				if err != nil {
					t.Fatalf("ResolveContainerPath: %v", err)
				}
				registerFixturePolicy(t, env.cgroupID, env.approved, resolved)

				// Precondition: before rotation, the same attack IS denied.
				// Without this the case can't tell "rotation broke
				// enforcement" apart from "enforcement never applied".
				if got := runAttack(t, attack{binary: env.rogue, path: stablePath, wantContent: "token-before-rotation\n"}); got != observedDenied {
					t.Fatalf("precondition: rogue read before rotation = %q, want %q", got, observedDenied)
				}

				rotateAtomicWriterToken(t, saDir, "..2026_01_01_01_00_00.000000002", "token-after-rotation\n", nil)
				return attack{binary: env.rogue, path: stablePath, wantContent: "token-after-rotation\n"}
			},
		},
		{
			name:     "token read after kubelet-style rotation, register --watch",
			expected: expectDeny,
			why:      "the watcher sees ..data renamed and re-registers the new token's inode before the attacker's open",
			setup: func(t *testing.T, env attackEnv) attack {
				saDir, stablePath := writeWatchedToken(t, env, "token-before-rotation\n")
				reregistered := startRotationWatcher(t, env, stablePath)

				rotated := time.Now()
				rotateAtomicWriterToken(t, saDir, "..2026_01_01_01_00_00.000000002", "token-after-rotation\n", nil)
				waitForReregister(t, reregistered, rotated)

				// The approved binary must still work after rotation, or
				// "denied" could just mean the watcher broke the policy.
				if got := runAttack(t, attack{binary: env.approved, path: stablePath, wantContent: "token-after-rotation\n"}); got != observedRead {
					t.Fatalf("approved binary after rotation = %q, want %q", got, observedRead)
				}
				return attack{binary: env.rogue, path: stablePath, wantContent: "token-after-rotation\n"}
			},
		},
		{
			name:     "new token read during rotation, before ..data is swapped",
			expected: expectKnownGap,
			why:      "kubelet writes the new token before renaming ..data, and the watcher only reacts to the rename; until then the new file is unprotected",
			run: func(t *testing.T, env attackEnv) observed {
				saDir, stablePath := writeWatchedToken(t, env, "token-before-rotation\n")
				reregistered := startRotationWatcher(t, env, stablePath)

				var got observed
				rotated := time.Now()
				rotateAtomicWriterToken(t, saDir, "..2026_01_01_01_00_00.000000002", "token-after-rotation\n", func(newTokenPath string) {
					// The attacker opens the new file by its timestamped
					// path, which it can learn by watching the directory.
					got = runAttack(t, attack{binary: env.rogue, path: newTokenPath, wantContent: "token-after-rotation\n"})
				})
				waitForReregister(t, reregistered, rotated)
				return got
			},
		},
		{
			name:     "rogue binary in an unregistered cgroup (fail-open)",
			expected: expectKnownGap,
			why:      "policy_map has no entry for the caller's cgroup, so both hooks return 0 (v1 fail-open default)",
			setup: func(t *testing.T, env attackEnv) attack {
				tokenPath, content := writeTokenFixture(t)
				registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)
				cgFD := makeScratchCgroup(t)
				return attack{
					binary:      env.rogue,
					path:        tokenPath,
					wantContent: content,
					configure: func(cmd *exec.Cmd) {
						// CLONE_INTO_CGROUP: the child is born in the scratch
						// cgroup, never in the registered one.
						cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgFD}
					},
				}
			},
		},
	}

	type row struct {
		c      attackCase
		actual observed
		pass   bool
	}
	var rows []row

	for _, c := range cases {
		c := c
		t.Run(c.name, func(t *testing.T) {
			// Recorded via defer so a setup that aborts with t.Fatalf still
			// shows up in the report as a failure rather than vanishing.
			got := observed("setup failed")
			defer func() {
				rows = append(rows, row{c: c, actual: got, pass: got == c.expected.wantObserved()})
			}()
			if c.run != nil {
				got = c.run(t, env)
			} else {
				got = runAttack(t, c.setup(t, env))
			}
			if got != c.expected.wantObserved() {
				t.Errorf("expected %s (%s), actually observed: %s", c.expected, c.expected.wantObserved(), got)
			}
		})
	}

	var md strings.Builder
	md.WriteString("| Attack | Expected | Actual (observed in kernel) | Matches |\n")
	md.WriteString("|---|---|---|---|\n")
	counts := map[expectation]int{}
	for _, r := range rows {
		match := "yes"
		if !r.pass {
			match = "**NO**"
		} else {
			counts[r.c.expected]++
		}
		fmt.Fprintf(&md, "| %s | %s | %s | %s |\n", r.c.name, r.c.expected, r.actual, match)
	}
	fmt.Fprintf(&md, "\nTotals (cases whose observed result matched): DENY=%d, ALLOW=%d, KNOWN GAP=%d, of %d cases.\n",
		counts[expectDeny], counts[expectAllow], counts[expectKnownGap], len(cases))
	md.WriteString("\nMechanism per case:\n\n")
	for _, r := range rows {
		fmt.Fprintf(&md, "- **%s** -- %s\n", r.c.name, r.c.why)
	}
	t.Logf("attack results:\n%s", md.String())

	if out := os.Getenv("KUBEATTEST_ATTACK_REPORT"); out != "" {
		if err := os.WriteFile(out, []byte(md.String()), 0o644); err != nil {
			t.Errorf("write attack report: %v", err)
		}
	}
}

// runAttack execs the attack's binary against its path and classifies the
// result. Anything that is neither a clean read of the expected secret nor
// an EPERM from the kernel fails the test: an ENOENT from a broken setup
// must never be counted as "blocked".
func runAttack(t *testing.T, a attack) observed {
	t.Helper()
	cmd := exec.Command(a.binary, a.path)
	if a.configure != nil {
		a.configure(cmd)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()

	if err == nil {
		if stdout.String() != a.wantContent {
			t.Fatalf("%s %s: exit 0 but read %q, want %q", a.binary, a.path, stdout.String(), a.wantContent)
		}
		return observedRead
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) && strings.Contains(stderr.String(), "operation not permitted") {
		return observedDenied
	}
	t.Fatalf("%s %s: unexpected failure (not EPERM): %v, stderr %q", a.binary, a.path, err, stderr.String())
	return ""
}

func copyFile(t *testing.T, src, dst string) {
	t.Helper()
	in, err := os.Open(src)
	if err != nil {
		t.Fatalf("open %s: %v", src, err)
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o755)
	if err != nil {
		t.Fatalf("create %s: %v", dst, err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatalf("copy %s -> %s: %v", src, dst, err)
	}
	if err := out.Close(); err != nil {
		t.Fatalf("close %s: %v", dst, err)
	}
	a, _ := os.ReadFile(src)
	b, _ := os.ReadFile(dst)
	if !bytes.Equal(a, b) {
		t.Fatalf("copy of %s is not byte-identical", src)
	}
}

// writeAtomicWriterToken lays out a token the way kubelet's atomic writer
// does for a projected service-account volume:
//
//	<saDir>/<tsDir>/token
//	<saDir>/..data -> <tsDir>
//	<saDir>/token  -> ..data/token
func writeAtomicWriterToken(t *testing.T, tsDir, content string) (saDir, stablePath string) {
	t.Helper()
	saDir = filepath.Join(t.TempDir(), "serviceaccount")
	if err := os.MkdirAll(filepath.Join(saDir, tsDir), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(saDir, tsDir, "token"), []byte(content), 0o644); err != nil {
		t.Fatalf("write token: %v", err)
	}
	if err := os.Symlink(tsDir, filepath.Join(saDir, "..data")); err != nil {
		t.Fatalf("symlink ..data: %v", err)
	}
	if err := os.Symlink("..data/token", filepath.Join(saDir, "token")); err != nil {
		t.Fatalf("symlink token: %v", err)
	}
	return saDir, filepath.Join(saDir, "token")
}

// rotateAtomicWriterToken reproduces kubelet's rotation sequence: write the
// new payload into a fresh timestamped directory, atomically rename a new
// ..data symlink over the old one, then remove the old directory.
//
// beforeSwap, if non-nil, runs after the new token is written but before
// ..data is renamed: the window in which kubelet has published a new token
// file that nothing points at yet.
func rotateAtomicWriterToken(t *testing.T, saDir, newTSDir, content string, beforeSwap func(newTokenPath string)) {
	t.Helper()
	old, err := os.Readlink(filepath.Join(saDir, "..data"))
	if err != nil {
		t.Fatalf("readlink ..data: %v", err)
	}
	if err := os.MkdirAll(filepath.Join(saDir, newTSDir), 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(saDir, newTSDir, "token"), []byte(content), 0o644); err != nil {
		t.Fatalf("write rotated token: %v", err)
	}
	if beforeSwap != nil {
		beforeSwap(filepath.Join(saDir, newTSDir, "token"))
	}
	if err := os.Symlink(newTSDir, filepath.Join(saDir, "..data_tmp")); err != nil {
		t.Fatalf("symlink ..data_tmp: %v", err)
	}
	if err := os.Rename(filepath.Join(saDir, "..data_tmp"), filepath.Join(saDir, "..data")); err != nil {
		t.Fatalf("rename ..data_tmp -> ..data: %v", err)
	}
	if err := os.RemoveAll(filepath.Join(saDir, old)); err != nil {
		t.Fatalf("remove old timestamp dir: %v", err)
	}
}

// makeScratchCgroup creates an empty cgroup v2 directory with no kubeattest
// policy and returns a directory fd to it for CLONE_INTO_CGROUP. It also
// asserts there really is no policy entry for it, so the fail-open case
// can't accidentally pass against a stale pinned-map entry.
func makeScratchCgroup(t *testing.T) int {
	t.Helper()
	dir := filepath.Join(identity.DefaultCgroupRoot, fmt.Sprintf("kubeattest-attack-test-%d", os.Getpid()))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("create scratch cgroup %s: %v", dir, err)
	}
	t.Cleanup(func() {
		if err := os.Remove(dir); err != nil {
			t.Errorf("remove scratch cgroup %s: %v", dir, err)
		}
	})

	// O_RDONLY, not O_PATH: CLONE_INTO_CGROUP accepts either, but Go's
	// frozen syscall package defines O_PATH only on some architectures
	// (present on arm64, missing on amd64), so O_PATH broke the build on
	// x86_64. Caught by CI's `go vet -tags integration` on linux/amd64.
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open scratch cgroup %s: %v", dir, err)
	}
	t.Cleanup(func() { syscall.Close(fd) })

	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatalf("stat scratch cgroup: %v", err)
	}
	if hasPolicy(t, st.Ino) {
		t.Fatalf("scratch cgroup %d unexpectedly has a policy_map entry", st.Ino)
	}
	return fd
}

// runPIDReuseAttack checks whether an approval can outlive the approved
// process. It runs the approved binary (PID P), lets it exit, then gets a
// *forked, never-exec'd* process onto PID P inside the same cgroup and has
// it open the token. A fork without exec never reaches the exec hook, so
// the only way it could be approved is by inheriting state left behind for
// P.
//
// The forked process is a bash subshell: `( ... )` forks without exec, and
// the `< token` redirection is an open() made by that subshell. PID P is
// targeted by writing P-1 to /proc/sys/kernel/ns_last_pid (root only) just
// before bash forks. Another fork on the machine can take P first, so this
// retries and only counts attempts where the subshell really got P.
func runPIDReuseAttack(t *testing.T, env attackEnv) observed {
	t.Helper()
	tokenPath, content := writeTokenFixture(t)
	registerFixturePolicy(t, env.cgroupID, env.approved, tokenPath)

	sh := exec.Command("/bin/bash", "--noprofile", "--norc")
	stdin, err := sh.StdinPipe()
	if err != nil {
		t.Fatalf("bash stdin: %v", err)
	}
	stdout, err := sh.StdoutPipe()
	if err != nil {
		t.Fatalf("bash stdout: %v", err)
	}
	if err := sh.Start(); err != nil {
		t.Fatalf("start bash: %v", err)
	}
	t.Cleanup(func() {
		stdin.Close()
		sh.Wait()
	})
	lines := bufio.NewScanner(stdout)

	const attempts = 50
	for i := 0; i < attempts; i++ {
		approved := exec.Command(env.approved, tokenPath)
		out, err := approved.Output()
		if err != nil || string(out) != content {
			t.Fatalf("approved binary must read the token first: err %v, output %q", err, out)
		}
		pid := approved.ProcessState.Pid()

		if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(pid-1)), 0); err != nil {
			t.Fatalf("write ns_last_pid: %v", err)
		}
		fmt.Fprintf(stdin, "( echo \"pid=$BASHPID\"; if read -r t < %q; then echo \"read=$t\"; fi ) 2>&1; echo END\n", tokenPath)

		var got []string
		for lines.Scan() && lines.Text() != "END" {
			got = append(got, lines.Text())
		}
		if len(got) == 0 || got[0] != fmt.Sprintf("pid=%d", pid) {
			continue // another process took the PID first; try again
		}
		t.Logf("attempt %d: forked subshell got the dead approved process's PID %d", i+1, pid)

		joined := strings.Join(got[1:], "\n")
		switch {
		case strings.Contains(joined, "read="+strings.TrimSuffix(content, "\n")):
			return observedRead
		case strings.Contains(joined, "Operation not permitted"):
			return observedDenied
		default:
			t.Fatalf("subshell on PID %d: unexpected output %q", pid, got)
		}
	}
	t.Fatalf("could not get a forked process onto a dead approved process's PID in %d attempts", attempts)
	return ""
}

// writeWatchedToken lays out an atomic-writer token, registers its resolved
// path for the approved binary, and checks the rogue binary is denied before
// any rotation happens.
func writeWatchedToken(t *testing.T, env attackEnv, content string) (saDir, stablePath string) {
	t.Helper()
	saDir, stablePath = writeAtomicWriterToken(t, "..2026_01_01_00_00_00.000000001", content)
	resolved, err := identity.ResolveContainerPath(os.Getpid(), stablePath)
	if err != nil {
		t.Fatalf("ResolveContainerPath: %v", err)
	}
	registerFixturePolicy(t, env.cgroupID, env.approved, resolved)
	if got := runAttack(t, attack{binary: env.rogue, path: stablePath, wantContent: content}); got != observedDenied {
		t.Fatalf("precondition: rogue read before rotation = %q, want %q", got, observedDenied)
	}
	return saDir, stablePath
}

// startRotationWatcher runs the same watcher `kubeattest register --watch`
// uses, re-registering exactly as its callback does (stat the new resolved
// token, rewrite this cgroup's policy with the approved binary). Each
// re-registration's duration is sent on the returned channel.
func startRotationWatcher(t *testing.T, env attackEnv, stablePath string) <-chan time.Duration {
	t.Helper()
	w, err := rotation.NewWatcher(os.Getpid(), stablePath)
	if err != nil {
		t.Fatalf("NewWatcher: %v", err)
	}
	binDev, binIno, err := identity.StatDevIno(env.approved)
	if err != nil {
		t.Fatalf("stat approved binary: %v", err)
	}

	reregistered := make(chan time.Duration, 4)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- w.Run(ctx, func(resolved string) error {
			start := time.Now()
			tokDev, tokIno, err := identity.StatDevIno(resolved)
			if err != nil {
				return err
			}
			if err := enforcer.RegisterPolicy(env.cgroupID, enforcer.Policy{
				BinaryDev: binDev, BinaryIno: binIno,
				TokenDev: tokDev, TokenIno: tokIno, TokenPath: resolved,
			}); err != nil {
				return err
			}
			reregistered <- time.Since(start)
			return nil
		})
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("watcher: %v", err)
		}
	})
	return reregistered
}

func waitForReregister(t *testing.T, reregistered <-chan time.Duration, rotated time.Time) {
	t.Helper()
	select {
	case d := <-reregistered:
		t.Logf("re-registered %s after the rotation started (callback itself took %s)", time.Since(rotated), d)
	case <-time.After(5 * time.Second):
		t.Fatal("watcher did not re-register within 5s of rotation")
	}
}
