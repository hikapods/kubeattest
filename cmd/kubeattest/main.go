// Command kubeattest is the single entrypoint for all of this project's
// userspace pieces: a preflight capability check, policy registration, and
// the long-running enforcer that loads/attaches the real BPF programs and
// streams their audit events.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/hikapods/kubeattest/pkg/enforcer"
	"github.com/hikapods/kubeattest/pkg/identity"
	"github.com/hikapods/kubeattest/pkg/preflight"
	"github.com/hikapods/kubeattest/pkg/registry"
	"github.com/hikapods/kubeattest/pkg/rotation"
	"github.com/hikapods/kubeattest/pkg/spiffeid"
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
	case "ca":
		err = runCA(os.Args[2:])
	case "issuer":
		err = runIssuer(os.Args[2:])
	case "svid":
		err = runSVID(os.Args[2:])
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

  kubeattest register --pid PID [--binary PATH --token-path PATH [--watch]]
                      [--spiffe-id ID [--registry-dir DIR]]
      Register policy for the cgroup a running process (--pid) belongs to:
      the binary at --binary is the only one allowed to open --token-path
      within that cgroup. Requires root. See demo/run-demo.sh for the
      ordering this depends on.

      With --spiffe-id, also records the identity the issuer gives
      processes in that cgroup.

      With --watch, keeps running: re-registers the token each time kubelet
      rotates it, and removes the policy when the pod's token volume goes
      away. Stopping it with SIGINT/SIGTERM leaves the policy in place.

  kubeattest run
      Load and attach the enforcer, streaming audit events (JSON lines) to
      stdout until interrupted. Requires root.

  kubeattest ca init --trust-domain DOMAIN [--dir DIR]
      Create a root CA and an intermediate CA constrained to DOMAIN. Move
      root.key off the node afterwards; the issuer never needs it.

  kubeattest issuer [--ca-dir DIR] [--registry-dir DIR] [--socket PATH] [--ttl 5m]
      Serve X.509-SVIDs on a Unix socket to processes in registered
      cgroups, logging each decision as a JSON line. Requires root.

  kubeattest svid fetch [--socket PATH] --out DIR
      Ask the issuer for an SVID; writes svid.pem, svid.key, bundle.pem.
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
	watch := fs.Bool("watch", false, "keep running and re-register when kubelet rotates the token; remove the policy when the pod's token volume goes away")
	spiffeIDFlag := fs.String("spiffe-id", "", "SPIFFE ID the issuer should give processes in that cgroup")
	registryDir := fs.String("registry-dir", registry.DefaultDir, "identity registry directory (root-only; never mount it into a pod)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	tokenPolicy := *binaryPath != "" || *tokenPath != ""
	switch {
	case *pid == 0:
		fs.Usage()
		return fmt.Errorf("--pid is required")
	case tokenPolicy && (*binaryPath == "" || *tokenPath == ""):
		fs.Usage()
		return fmt.Errorf("--binary and --token-path go together")
	case !tokenPolicy && *spiffeIDFlag == "":
		fs.Usage()
		return fmt.Errorf("give --binary and --token-path, --spiffe-id, or both")
	case *watch && !tokenPolicy:
		return fmt.Errorf("--watch needs --token-path")
	}

	cgroupID, err := identity.CgroupIDForPID(*pid)
	if err != nil {
		return fmt.Errorf("resolve cgroup for pid %d: %w", *pid, err)
	}

	var reg *registry.Registry
	if *spiffeIDFlag != "" {
		id, err := spiffeid.Parse(*spiffeIDFlag)
		if err != nil {
			return err
		}
		if reg, err = registry.Open(*registryDir); err != nil {
			return err
		}
		if err := reg.Put(cgroupID, id); err != nil {
			return err
		}
		fmt.Printf("registered identity: cgroup %d -> %s\n", cgroupID, id)
	}
	if !tokenPolicy {
		return nil
	}

	dev, ino, err := identity.StatDevIno(*binaryPath)
	if err != nil {
		return err
	}

	sum, err := sha256File(*binaryPath)
	if err != nil {
		return fmt.Errorf("sha256 %s: %w", *binaryPath, err)
	}
	base := enforcer.Policy{BinaryDev: dev, BinaryIno: ino, SHA256: sum}

	// Start watching before the first registration, so a rotation that
	// lands in between is not missed.
	var w *rotation.Watcher
	if *watch {
		if w, err = rotation.NewWatcher(*pid, *tokenPath); err != nil {
			return err
		}
	}

	// Resolve the token path's symlink chain as pid's own mount namespace
	// sees it, not the literal path a caller passed. Kubernetes mounts a
	// projected service-account token through an "atomic writer" symlink
	// farm (token -> ..data/token -> ..<timestamp>/token). The kernel
	// matches the token by inode, so this resolved path is what gets
	// stat'd and recorded for audit, not what gets compared -- but it has
	// to be the real file inside the container, which a naive walk through
	// /proc/<pid>/root gets wrong. See identity.ResolveContainerPath.
	resolvedTokenPath, err := identity.ResolveContainerPath(*pid, *tokenPath)
	if err != nil {
		return err
	}
	tokenDev, tokenIno, err := registerToken(cgroupID, *pid, base, resolvedTokenPath)
	if err != nil {
		return err
	}
	fmt.Printf("registered policy: cgroup %d may open %q (resolved from %q; token dev=%d ino=%d) only via %s (dev=%d ino=%d sha256=%x)\n",
		cgroupID, resolvedTokenPath, *tokenPath, tokenDev, tokenIno, *binaryPath, dev, ino, sum)

	if w == nil {
		return nil
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Printf("watching %s for token rotation\n", *tokenPath)
	err = w.Run(ctx, func(resolved string) error {
		start := time.Now()
		tokenDev, tokenIno, err := registerToken(cgroupID, *pid, base, resolved)
		if err != nil {
			return err
		}
		fmt.Printf("token rotated: re-registered cgroup %d for %q (token dev=%d ino=%d) in %s\n",
			cgroupID, resolved, tokenDev, tokenIno, time.Since(start))
		return nil
	})
	if errors.Is(err, rotation.ErrWatchedDirGone) {
		// The pod is gone. Drop its entry rather than leave a policy whose
		// token inode the filesystem may hand to an unrelated file.
		if err := enforcer.UnregisterPolicy(cgroupID); err != nil {
			return err
		}
		fmt.Printf("token volume gone: removed policy for cgroup %d\n", cgroupID)
		if reg != nil {
			if err := reg.Delete(cgroupID); err != nil {
				return err
			}
			fmt.Printf("token volume gone: removed identity for cgroup %d\n", cgroupID)
		}
		return nil
	}
	// On SIGINT/SIGTERM the policy is left in place: stopping the watcher
	// should not switch enforcement off for a pod that is still running.
	return err
}

// registerToken stats the token at resolved (a path inside pid's mount
// namespace, symlinks already resolved) and writes cgroupID's policy with
// base's binary identity. A single stat() through /proc/<pid>/root is safe
// here (the kernel enters the task's root itself), and resolved has no
// symlinks left in it.
func registerToken(cgroupID uint64, pid int, base enforcer.Policy, resolved string) (dev uint32, ino uint64, err error) {
	dev, ino, err = identity.StatDevIno(fmt.Sprintf("/proc/%d/root%s", pid, resolved))
	if err != nil {
		return 0, 0, fmt.Errorf("stat token inside pid %d's mount namespace: %w", pid, err)
	}
	p := base
	p.TokenDev, p.TokenIno, p.TokenPath = dev, ino, resolved
	if err := enforcer.RegisterPolicy(cgroupID, p); err != nil {
		return 0, 0, err
	}
	return dev, ino, nil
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
