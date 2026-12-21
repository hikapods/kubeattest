package issuer

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/hikapods/kubeattest/pkg/ca"
	"github.com/hikapods/kubeattest/pkg/registry"
	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) records(t *testing.T) []AuditRecord {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []AuditRecord
	sc := bufio.NewScanner(bytes.NewReader(s.b.Bytes()))
	for sc.Scan() {
		var r AuditRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("audit line %q: %v", sc.Text(), err)
		}
		out = append(out, r)
	}
	return out
}

type fixture struct {
	socket string
	reg    *registry.Registry
	ca     *ca.Authority
	audit  *syncBuffer
}

// startServer runs an issuer whose PeerFunc always reports peer (or
// peerErr), so the HTTP, registry and signing paths can be tested without
// a Linux kernel. PeerFromPidfd itself is tested in test/integration.
func startServer(t *testing.T, peer Peer, peerErr error) *fixture {
	t.Helper()
	// Unix socket paths are limited to ~104 bytes on macOS, and t.TempDir
	// paths can be longer than that.
	dir, err := os.MkdirTemp("", "ka")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })

	authority, err := ca.Init(filepath.Join(dir, "ca"), "cluster.local")
	if err != nil {
		t.Fatal(err)
	}
	reg, err := registry.Open(filepath.Join(dir, "reg"))
	if err != nil {
		t.Fatal(err)
	}
	f := &fixture{socket: filepath.Join(dir, "s.sock"), reg: reg, ca: authority, audit: &syncBuffer{}}
	l, err := Listen(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{
		CA: authority, Registry: reg, Audit: f.audit,
		Peer: func(net.Conn) (Peer, error) { return peer, peerErr },
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Serve: %v", err)
		}
	})
	return f
}

func TestFetchForRegisteredCgroup(t *testing.T) {
	f := startServer(t, Peer{PID: 1234, CgroupID: 77}, nil)
	id, _ := spiffeid.Parse("spiffe://cluster.local/ns/default/agent/summarizer")
	if err := f.reg.Put(77, id); err != nil {
		t.Fatal(err)
	}

	before := time.Now()
	svid, err := Fetch(context.Background(), f.socket)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if svid.ID != id {
		t.Errorf("SVID ID = %s, want %s", svid.ID, id)
	}
	if !svid.Bundle[0].Equal(f.ca.Root()) {
		t.Error("bundle is not the CA root")
	}
	if d := svid.ExpiresAt.Sub(before); d < DefaultTTL-time.Second || d > DefaultTTL+time.Second {
		t.Errorf("SVID expires %s after the request, want about %s", d, DefaultTTL)
	}

	recs := f.audit.records(t)
	if len(recs) != 1 || recs[0].Decision != "issue" || recs[0].CgroupID != 77 || recs[0].PID != 1234 || recs[0].SPIFFEID != id.String() {
		t.Errorf("audit = %+v, want one issue record for pid 1234 cgroup 77", recs)
	}
}

func TestFetchDenied(t *testing.T) {
	cases := []struct {
		name    string
		peer    Peer
		peerErr error
	}{
		{"cgroup not registered", Peer{PID: 1, CgroupID: 99}, nil},
		{"peer not identified", Peer{}, errors.New("connecting process has exited")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := startServer(t, c.peer, c.peerErr)
			id, _ := spiffeid.Parse("spiffe://cluster.local/ns/default/agent/a")
			if err := f.reg.Put(77, id); err != nil { // a different cgroup
				t.Fatal(err)
			}
			_, err := Fetch(context.Background(), f.socket)
			var denied *DeniedError
			if !errors.As(err, &denied) || denied.Status != http.StatusForbidden {
				t.Fatalf("Fetch error = %v, want a 403 DeniedError", err)
			}
			recs := f.audit.records(t)
			if len(recs) != 1 || recs[0].Decision != "deny" || recs[0].Reason == "" {
				t.Errorf("audit = %+v, want one deny record with a reason", recs)
			}
		})
	}
}

func TestWriteFiles(t *testing.T) {
	f := startServer(t, Peer{PID: 1, CgroupID: 5}, nil)
	id, _ := spiffeid.Parse("spiffe://cluster.local/ns/default/agent/a")
	if err := f.reg.Put(5, id); err != nil {
		t.Fatal(err)
	}
	svid, err := Fetch(context.Background(), f.socket)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "svid")
	if err := svid.WriteFiles(out); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(filepath.Join(out, "svid.key"))
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Errorf("svid.key mode %o, want 600", info.Mode().Perm())
	}
	for _, name := range []string{"svid.pem", "bundle.pem"} {
		if _, err := os.Stat(filepath.Join(out, name)); err != nil {
			t.Error(err)
		}
	}
}
