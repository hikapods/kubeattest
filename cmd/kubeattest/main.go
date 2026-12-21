// Command kubeattest is the single entrypoint for all of this project's
// userspace pieces: a preflight capability check, policy registration, and
// the long-running enforcer that loads/attaches the real BPF programs and
// streams their audit events.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"github.com/hikapods/kubeattest/pkg/enforcer"
	"github.com/hikapods/kubeattest/pkg/identity"
	"github.com/hikapods/kubeattest/pkg/preflight"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "preflight":
		err = runPreflight()
	case "register":
		err = runRegister(os.Args[2:])
	case "run":
		err = runEnforcer()
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown subcommand %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "kubeattest %s: %v\n", os.Args[1], err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `kubeattest: workload identity attestation via eBPF/LSM

Usage:
  kubeattest preflight
      Check whether this host can load and attach the real LSM hooks
      kubeattest's enforcer uses. Run this before anything else -- see
      docs/DEV_ENVIRONMENT.md if it fails.

  kubeattest register --pid PID --binary PATH --token-path PATH
      Register policy for the cgroup a running process (--pid) belongs to:
      the binary at --binary is the only one allowed to open --token-path
      within that cgroup. Requires root. See demo/run-demo.sh for the
      ordering this depends on.

  kubeattest run
      Load and attach the enforcer, streaming audit events (JSON lines) to
      stdout until interrupted. Requires root.
`)
}

func runPreflight() error {
	if err := preflight.CheckLSMBPFSupport(); err != nil {
		return err
	}
	fmt.Println("OK: this host can load and attach BPF LSM programs on bprm_check_security")
	return nil
}

func runRegister(args []string) error {
	fs := flag.NewFlagSet("register", flag.ExitOnError)
	pid := fs.Int("pid", 0, "PID of a process already running in the target cgroup (required)")
	binaryPath := fs.String("binary", "", "path to the one binary allowed to open --token-path in that cgroup (required)")
	tokenPath := fs.String("token-path", "", "path to the credential file being protected (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *pid == 0 || *binaryPath == "" || *tokenPath == "" {
		fs.Usage()
		return fmt.Errorf("--pid, --binary, and --token-path are all required")
	}

	cgroupID, err := identity.CgroupIDForPID(*pid)
	if err != nil {
		return fmt.Errorf("resolve cgroup for pid %d: %w", *pid, err)
	}

	dev, ino, err := identity.StatDevIno(*binaryPath)
	if err != nil {
		return err
	}

	sum, err := sha256File(*binaryPath)
	if err != nil {
		return fmt.Errorf("sha256 %s: %w", *binaryPath, err)
	}

	// Resolve the token path's symlink chain as pid's own mount namespace
	// sees it, not the literal path a caller passed. Kubernetes mounts a
	// projected service-account token through an "atomic writer" symlink
	// farm (token -> ..data/token -> ..<timestamp>/token). The kernel now
	// matches the token by inode (stat'd below), so this resolved path is
	// what gets stat'd and recorded for audit, not what gets compared --
	// but it has to be the real file inside the container, which a naive
	// walk through /proc/<pid>/root gets wrong. See
	// identity.ResolveContainerPath's doc comment.
	resolvedTokenPath, err := identity.ResolveContainerPath(*pid, *tokenPath)
	if err != nil {
		return err
	}

	// The kernel matches the token by (dev, inode), so stat it as pid's own
	// mount namespace sees it. A single stat() through /proc/<pid>/root is
	// safe here (the kernel enters the task's root itself; see
	// identity.ResolveContainerPath's comment), and resolvedTokenPath has no
	// symlinks left in it anyway.
	tokenDev, tokenIno, err := identity.StatDevIno(fmt.Sprintf("/proc/%d/root%s", *pid, resolvedTokenPath))
	if err != nil {
		return fmt.Errorf("stat token inside pid %d's mount namespace: %w", *pid, err)
	}

	if err := enforcer.RegisterPolicy(cgroupID, enforcer.Policy{
		BinaryDev: dev,
		BinaryIno: ino,
		TokenDev:  tokenDev,
		TokenIno:  tokenIno,
		TokenPath: resolvedTokenPath,
		SHA256:    sum,
	}); err != nil {
		return err
	}

	fmt.Printf("registered policy: cgroup %d may open %q (resolved from %q; token dev=%d ino=%d) only via %s (dev=%d ino=%d sha256=%x)\n",
		cgroupID, resolvedTokenPath, *tokenPath, tokenDev, tokenIno, *binaryPath, dev, ino, sum)
	return nil
}

func runEnforcer() error {
	e, err := enforcer.LoadAndAttach()
	if err != nil {
		return err
	}
	defer e.Close()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)

	events := e.Events()
	enc := json.NewEncoder(os.Stdout)

	for {
		select {
		case <-sigCh:
			return nil
		case ev, ok := <-events:
			if !ok {
				return fmt.Errorf("event stream closed unexpectedly")
			}
			_ = enc.Encode(map[string]any{
				"cgroup_id": ev.CgroupID,
				"pid_tgid":  ev.PidTgid,
				"hook":      enforcer.HookName(ev.Hook),
				"decision":  enforcer.DecisionName(ev.Decision),
				"path":      ev.PathString(),
			})
		}
	}
}

func sha256File(path string) ([32]byte, error) {
	var sum [32]byte
	data, err := os.ReadFile(path)
	if err != nil {
		return sum, err
	}
	return sha256.Sum256(data), nil
}
