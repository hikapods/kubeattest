//go:build integration

package integration

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/hikapods/kubeattest/pkg/ca"
	"github.com/hikapods/kubeattest/pkg/identity"
	"github.com/hikapods/kubeattest/pkg/issuer"
	"github.com/hikapods/kubeattest/pkg/registry"
	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

// These tests run the issuer in-process with the real peer lookup and
// real cgroups, and run clients as separate processes placed into scratch
// cgroups with CLONE_INTO_CGROUP. They don't need the BPF enforcer.

type issuerEnv struct {
	socket string
	reg    *registry.Registry
	ca     *ca.Authority
	audit  *auditLog
}

type auditLog struct {
	mu   chan struct{}
	recs []issuer.AuditRecord
}

func (a *auditLog) Write(p []byte) (int, error) {
	var r issuer.AuditRecord
	if err := json.Unmarshal(p, &r); err != nil {
		return 0, err
	}
	a.mu <- struct{}{}
	a.recs = append(a.recs, r)
	<-a.mu
	return len(p), nil
}

func (a *auditLog) all() []issuer.AuditRecord {
	a.mu <- struct{}{}
	defer func() { <-a.mu }()
	return slices.Clone(a.recs)
}

func startIssuer(t *testing.T, peer issuer.PeerFunc) issuerEnv {
	t.Helper()
	dir := t.TempDir()
	authority, err := ca.Init(filepath.Join(dir, "ca"), "cluster.local")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Open(filepath.Join(dir, "identities"))
	if err != nil {
		t.Fatal(err)
	}
	env := issuerEnv{socket: filepath.Join(dir, "agent.sock"), reg: reg, ca: authority, audit: &auditLog{mu: make(chan struct{}, 1)}}
	l, err := issuer.Listen(env.socket)
	if err != nil {
		t.Fatal(err)
	}
	s := &issuer.Server{CA: authority, Registry: reg, Peer: peer, Audit: env.audit}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return env
}

// scratchCgroup creates an empty cgroup and returns a directory fd for
// CLONE_INTO_CGROUP and its cgroup ID. Every process put in it must be
// gone before the test ends, or the cleanup's rmdir fails.
func scratchCgroup(t *testing.T, name string) (fd int, id uint64) {
	t.Helper()
	dir := filepath.Join(identity.DefaultCgroupRoot, fmt.Sprintf("kubeattest-issuer-test-%d-%s", os.Getpid(), name))
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatalf("create cgroup %s: %v", dir, err)
	}
	t.Cleanup(func() {
		// Processes can take a moment to leave after they're reaped.
		var err error
		for i := 0; i < 50; i++ {
			if err = os.Remove(dir); err == nil {
				return
			}
			time.Sleep(20 * time.Millisecond)
		}
		t.Errorf("remove cgroup %s: %v", dir, err)
	})
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { syscall.Close(fd) })
	var st syscall.Stat_t
	if err := syscall.Stat(dir, &st); err != nil {
		t.Fatal(err)
	}
	return fd, st.Ino
}

func inCgroup(cmd *exec.Cmd, cgroupFD int) *exec.Cmd {
	cmd.SysProcAttr = &syscall.SysProcAttr{UseCgroupFD: true, CgroupFD: cgroupFD}
	return cmd
}

// fetchResult runs `svidclient fetch` in a cgroup and returns the SPIFFE
// ID it was issued, or "" and the refusal if it was denied.
func fetchIn(t *testing.T, client string, cgroupFD int, socket string) (spiffeID, denied string) {
	t.Helper()
	out, err := inCgroup(exec.Command(client, "fetch", socket), cgroupFD).Output()
	return parseFetch(t, string(out), err)
}

func parseFetch(t *testing.T, out string, err error) (spiffeID, denied string) {
	t.Helper()
	out = strings.TrimSpace(out)
	if msg, ok := strings.CutPrefix(out, "denied: "); ok {
		return "", msg
	}
	if err != nil {
		t.Fatalf("svidclient: %v, output %q", err, out)
	}
	var r struct {
		SPIFFEID  string    `json:"spiffe_id"`
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("svidclient output %q: %v", out, err)
	}
	return r.SPIFFEID, ""
}

func mustSPIFFEID(t *testing.T, s string) spiffeid.ID {
	t.Helper()
	id, err := spiffeid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestIssuerIdentifiesCallerByCgroup(t *testing.T) {
	requireRoot(t)
	env := startIssuer(t, issuer.PeerFromPidfd)
	client := buildFixtureFrom(t, "svidclient", "svidclient")
	otherClient := buildFixtureFrom(t, "other-svidclient", "svidclient")

	regFD, regID := scratchCgroup(t, "registered")
	unregFD, unregID := scratchCgroup(t, "unregistered")
	want := mustSPIFFEID(t, "spiffe://cluster.local/ns/default/agent/summarizer")
	if err := env.reg.Put(regID, want); err != nil {
		t.Fatal(err)
	}

	if got, denied := fetchIn(t, client, regFD, env.socket); got != want.String() {
		t.Errorf("process in registered cgroup %d: got %q (denied: %q), want %s", regID, got, denied, want)
	}
	if got, denied := fetchIn(t, client, unregFD, env.socket); got != "" || denied == "" {
		t.Errorf("process in unregistered cgroup %d: got %q, want a refusal", unregID, got)
	} else {
		t.Logf("unregistered cgroup refused: %s", denied)
	}

	// KNOWN GAP until the kernel gates the socket (milestone 2): the issuer
	// identifies the pod, not the program, so any binary in the registered
	// cgroup gets the pod's identity.
	if got, _ := fetchIn(t, otherClient, regFD, env.socket); got == want.String() {
		t.Logf("KNOWN GAP: a different binary in the registered cgroup was also issued %s", got)
	} else {
		t.Errorf("different binary in registered cgroup: got %q; if the gap is closed, update this test and the docs", got)
	}

	var issued, denied int
	for _, r := range env.audit.all() {
		switch r.Decision {
		case "issue":
			issued++
			if r.CgroupID != regID {
				t.Errorf("issued for cgroup %d, want only %d", r.CgroupID, regID)
			}
		case "deny":
			denied++
		}
	}
	if issued != 2 || denied != 1 {
		t.Errorf("audit: %d issued, %d denied; want 2 and 1", issued, denied)
	}
}

// peerFromCred is the naive lookup PeerFromPidfd replaces: take the PID
// from SO_PEERCRED and read /proc/<pid>/cgroup. It is here only to show
// the handoff attack below works against it.
func peerFromCred(c net.Conn) (issuer.Peer, error) {
	raw, err := c.(*net.UnixConn).SyscallConn()
	if err != nil {
		return issuer.Peer{}, err
	}
	var cred *unix.Ucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return issuer.Peer{}, err
	}
	if credErr != nil {
		return issuer.Peer{}, credErr
	}
	cg, err := identity.CgroupIDForPID(int(cred.Pid))
	if err != nil {
		return issuer.Peer{}, err
	}
	return issuer.Peer{PID: int(cred.Pid), CgroupID: cg}, nil
}

// TestIssuerPIDReuseHandoff connects from an unregistered cgroup, hands the
// connection to a child, and lets the connecting process exit. A process in
// the registered cgroup is then started on the dead connector's PID, and
// only then does the child send its request. A lookup that trusts the PID
// sees the registered process; a pidfd still names the dead connector.
func TestIssuerPIDReuseHandoff(t *testing.T) {
	requireRoot(t)
	client := buildFixtureFrom(t, "svidclient", "svidclient")
	for _, c := range []struct {
		name      string
		peer      issuer.PeerFunc
		wantIssue bool
	}{
		{"SO_PEERCRED pid lookup (naive)", peerFromCred, true},
		{"SO_PEERPIDFD (PeerFromPidfd)", issuer.PeerFromPidfd, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := startIssuer(t, c.peer)
			regFD, regID := scratchCgroup(t, "registered")
			unregFD, _ := scratchCgroup(t, "unregistered")
			want := mustSPIFFEID(t, "spiffe://cluster.local/ns/default/agent/summarizer")
			if err := env.reg.Put(regID, want); err != nil {
				t.Fatal(err)
			}

			got, denied := runHandoff(t, client, env.socket, unregFD, regFD)
			switch {
			case c.wantIssue && got == want.String():
				t.Logf("attack worked: request from the unregistered cgroup was issued %s", got)
			case !c.wantIssue && got == "":
				t.Logf("attack refused: %s", denied)
			default:
				t.Errorf("got %q (denied %q), want issued=%v", got, denied, c.wantIssue)
			}
		})
	}
}

func runHandoff(t *testing.T, client, socket string, unregFD, regFD int) (spiffeID, denied string) {
	t.Helper()
	const attempts = 50
	for i := 0; i < attempts; i++ {
		// Plain pipes, not exec's StdinPipe/StdoutPipe: those are closed
		// when the connector exits, but the child keeps using them.
		inR, inW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		outR, outW, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		connector := inCgroup(exec.Command(client, "handoff", socket), unregFD)
		connector.Stdin, connector.Stdout, connector.Stderr = inR, outW, outW
		if err := connector.Start(); err != nil {
			t.Fatal(err)
		}
		inR.Close()
		outW.Close()
		lines := bufio.NewScanner(outR)
		if !lines.Scan() {
			t.Fatalf("connector printed nothing")
		}
		pidStr, ok := strings.CutPrefix(lines.Text(), "connector=")
		if !ok {
			t.Fatalf("connector: %q", lines.Text())
		}
		pid, _ := strconv.Atoi(pidStr)
		if err := connector.Wait(); err != nil {
			t.Fatalf("connector: %v", err)
		}

		// The connector is dead and reaped. Put a process from the
		// registered cgroup on its PID.
		if err := os.WriteFile("/proc/sys/kernel/ns_last_pid", []byte(strconv.Itoa(pid-1)), 0); err != nil {
			t.Fatalf("write ns_last_pid: %v", err)
		}
		squatter := inCgroup(exec.Command("sleep", "30"), regFD)
		if err := squatter.Start(); err != nil {
			t.Fatal(err)
		}
		if squatter.Process.Pid != pid {
			squatter.Process.Kill()
			squatter.Wait()
			inW.Close() // the child exits on EOF
			outR.Close()
			continue
		}
		t.Logf("attempt %d: registered-cgroup process now holds the dead connector's PID %d", i+1, pid)

		fmt.Fprintln(inW, "go")
		inW.Close()
		var out []string
		for lines.Scan() {
			out = append(out, lines.Text())
		}
		outR.Close()
		squatter.Process.Kill()
		squatter.Wait()
		if len(out) == 0 {
			t.Fatal("child printed nothing")
		}
		return parseFetch(t, out[0], nil)
	}
	t.Fatalf("could not get a registered-cgroup process onto the connector's PID in %d attempts", attempts)
	return "", ""
}

// TestIssuanceLatency measures a full fetch from a separate process:
// generating a P-256 key and CSR, the request over the Unix socket, the
// pidfd and cgroup lookup, the registry read, signing, and verifying the
// returned chain.
func TestIssuanceLatency(t *testing.T) {
	requireRoot(t)
	env := startIssuer(t, issuer.PeerFromPidfd)
	client := buildFixtureFrom(t, "svidclient", "svidclient")
	regFD, regID := scratchCgroup(t, "registered")
	if err := env.reg.Put(regID, mustSPIFFEID(t, "spiffe://cluster.local/ns/default/agent/bench")); err != nil {
		t.Fatal(err)
	}

	const n = 1000
	out, err := inCgroup(exec.Command(client, "bench", env.socket, strconv.Itoa(n)), regFD).Output()
	if err != nil {
		t.Fatalf("bench: %v", err)
	}
	var clientTimes []time.Duration
	for _, f := range strings.Fields(string(out)) {
		ns, err := strconv.ParseInt(f, 10, 64)
		if err != nil {
			t.Fatal(err)
		}
		clientTimes = append(clientTimes, time.Duration(ns))
	}
	var server []time.Duration
	for _, r := range env.audit.all() {
		d, err := time.ParseDuration(r.Duration)
		if err != nil || r.Decision != "issue" {
			t.Fatalf("audit record %+v", r)
		}
		server = append(server, d)
	}
	if len(clientTimes) != n || len(server) != n {
		t.Fatalf("%d client timings, %d server records; want %d each", len(clientTimes), len(server), n)
	}
	t.Logf("issuance, %d sequential fetches from one process:", n)
	t.Logf("  client round trip (keygen + CSR + request + verify): p50 %s  p90 %s  p99 %s", pct(clientTimes, 50), pct(clientTimes, 90), pct(clientTimes, 99))
	t.Logf("  issuer handler (peer lookup + registry + sign):      p50 %s  p90 %s  p99 %s", pct(server, 50), pct(server, 90), pct(server, 99))
}

func pct(ds []time.Duration, p int) time.Duration {
	s := slices.Clone(ds)
	slices.Sort(s)
	return s[(len(s)-1)*p/100].Round(time.Microsecond)
}
