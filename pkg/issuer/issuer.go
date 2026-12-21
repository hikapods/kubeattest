// Package issuer is the node-local service that gives a process an
// X.509-SVID for the pod it runs in.
//
// A process connects to a Unix socket and sends a CSR. The issuer does not
// take the process's word for who it is: it asks the kernel which process
// is on the other end of the socket (see Peer and PeerFromPidfd), looks up
// that process's cgroup, and signs a short-lived certificate for whatever
// SPIFFE ID is registered for that cgroup. A cgroup with no registered
// identity gets nothing.
//
// The wire protocol is HTTP/1.1 over the Unix socket: POST /v1/svid with a
// JSON body {"csr": <base64 DER>}. The issuer chooses the lifetime.
package issuer

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/hikapods/kubeattest/pkg/ca"
	"github.com/hikapods/kubeattest/pkg/registry"
)

// DefaultSocket is where the issuer listens on a node. Pods that should be
// able to ask for an identity mount its directory.
const DefaultSocket = "/run/kubeattest/agent/agent.sock"

// DefaultTTL is how long an issued certificate is valid (plus the CA's
// small backdate for clock skew).
const DefaultTTL = 5 * time.Minute

// Path is the request path for issuing an SVID.
const Path = "/v1/svid"

// maxRequest bounds the request body; a CSR is a few hundred bytes.
const maxRequest = 64 << 10

// Peer is the process on the other end of a connection, as the kernel
// reports it.
type Peer struct {
	PID      int
	CgroupID uint64
}

// PeerFunc identifies the process on the other end of c.
type PeerFunc func(c net.Conn) (Peer, error)

// Request is the JSON request body.
type Request struct {
	CSR []byte `json:"csr"` // DER; encoding/json base64-encodes []byte
}

// Response is the JSON response body on success.
type Response struct {
	SPIFFEID  string    `json:"spiffe_id"`
	SVIDPEM   string    `json:"svid_pem"`   // leaf, then intermediate
	BundlePEM string    `json:"bundle_pem"` // the trust anchor (root)
	ExpiresAt time.Time `json:"expires_at"`
}

type errorResponse struct {
	Error string `json:"error"`
}

// AuditRecord is one line of the issuer's JSON audit log.
type AuditRecord struct {
	Time     time.Time `json:"time"`
	Decision string    `json:"decision"` // "issue" or "deny"
	PID      int       `json:"pid,omitempty"`
	CgroupID uint64    `json:"cgroup_id,omitempty"`
	SPIFFEID string    `json:"spiffe_id,omitempty"`
	Serial   string    `json:"serial,omitempty"`
	NotAfter time.Time `json:"not_after,omitzero"`
	Reason   string    `json:"reason,omitempty"`
	Duration string    `json:"duration"` // time spent handling the request
}

// Server issues SVIDs. CA, Registry and Peer are required.
type Server struct {
	CA       *ca.Authority
	Registry *registry.Registry
	Peer     PeerFunc
	TTL      time.Duration // DefaultTTL if zero
	Audit    io.Writer     // JSON lines; os.Stdout if nil

	auditMu sync.Mutex
}

type connKey struct{}

// Serve serves on l until ctx is done.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+Path, s.handleSVID)
	hs := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		// The handler needs the connection itself: who is on the other end
		// is a property of the socket, not of anything in the request.
		ConnContext: func(ctx context.Context, c net.Conn) context.Context {
			return context.WithValue(ctx, connKey{}, c)
		},
	}
	stop := context.AfterFunc(ctx, func() { hs.Close() })
	defer stop()
	err := hs.Serve(l)
	if ctx.Err() != nil {
		return nil
	}
	return err
}

// Listen creates the Unix socket at path, replacing a stale socket file
// left by a previous run. The socket is world-connectable on purpose:
// identity comes from the connecting process's cgroup, not from who may
// open the socket, and an unregistered cgroup is refused.
func Listen(path string) (net.Listener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o666); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (s *Server) handleSVID(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	rec := AuditRecord{Decision: "deny"}
	status, msg := http.StatusOK, ""
	defer func() {
		rec.Time = start.UTC()
		rec.Duration = time.Since(start).String()
		if status != http.StatusOK {
			rec.Reason = msg
		}
		s.audit(rec)
	}()
	fail := func(code int, m string) {
		status, msg = code, m
		writeJSON(w, code, errorResponse{Error: m})
	}

	conn, _ := r.Context().Value(connKey{}).(net.Conn)
	if conn == nil {
		fail(http.StatusInternalServerError, "no connection in request context")
		return
	}
	peer, err := s.Peer(conn)
	if err != nil {
		fail(http.StatusForbidden, "could not identify the calling process: "+err.Error())
		return
	}
	rec.PID, rec.CgroupID = peer.PID, peer.CgroupID

	id, err := s.Registry.Get(peer.CgroupID)
	if errors.Is(err, registry.ErrNotRegistered) {
		fail(http.StatusForbidden, fmt.Sprintf("no identity registered for cgroup %d", peer.CgroupID))
		return
	}
	if err != nil {
		fail(http.StatusInternalServerError, "registry: "+err.Error())
		return
	}
	rec.SPIFFEID = id.String()

	var req Request
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxRequest)).Decode(&req); err != nil {
		fail(http.StatusBadRequest, "decode request: "+err.Error())
		return
	}
	ttl := s.TTL
	if ttl == 0 {
		ttl = DefaultTTL
	}
	chain, err := s.CA.Sign(req.CSR, id, ttl)
	if err != nil {
		fail(http.StatusBadRequest, err.Error())
		return
	}
	leaf := chain[0]
	rec.Decision, rec.Serial, rec.NotAfter = "issue", leaf.SerialNumber.Text(16), leaf.NotAfter.UTC()
	writeJSON(w, http.StatusOK, Response{
		SPIFFEID:  id.String(),
		SVIDPEM:   string(ca.CertsPEM(chain)),
		BundlePEM: string(ca.CertsPEM([]*x509.Certificate{s.CA.Root()})),
		ExpiresAt: leaf.NotAfter.UTC(),
	})
}

func (s *Server) audit(rec AuditRecord) {
	out := s.Audit
	if out == nil {
		out = os.Stdout
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return
	}
	s.auditMu.Lock()
	defer s.auditMu.Unlock()
	out.Write(append(line, '\n'))
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}
