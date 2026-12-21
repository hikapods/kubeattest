package issuer

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

// SVID is an issued identity: a private key that never left this process,
// the certificate chain for it, and the trust bundle to verify peers with.
type SVID struct {
	ID        spiffeid.ID
	Chain     []*x509.Certificate // leaf first
	Key       *ecdsa.PrivateKey
	Bundle    []*x509.Certificate
	ExpiresAt time.Time
}

// Fetch asks the issuer at socketPath for an SVID.
func Fetch(ctx context.Context, socketPath string) (*SVID, error) {
	var d net.Dialer
	return fetch(ctx, func(ctx context.Context) (net.Conn, error) {
		return d.DialContext(ctx, "unix", socketPath)
	})
}

// FetchOverConn asks for an SVID over an already-connected socket. The
// issuer identifies whoever connected it, which is not necessarily the
// caller; this exists for tests of exactly that.
func FetchOverConn(ctx context.Context, c net.Conn) (*SVID, error) {
	used := false
	return fetch(ctx, func(context.Context) (net.Conn, error) {
		if used {
			return nil, errors.New("connection already used")
		}
		used = true
		return c, nil
	})
}

func fetch(ctx context.Context, dial func(context.Context) (net.Conn, error)) (*SVID, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(Request{CSR: csr})
	if err != nil {
		return nil, err
	}

	client := &http.Client{Transport: &http.Transport{
		DialContext:       func(ctx context.Context, _, _ string) (net.Conn, error) { return dial(ctx) },
		DisableKeepAlives: true,
	}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://kubeattest"+Path, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		var e errorResponse
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return nil, &DeniedError{Status: resp.StatusCode, Message: e.Error}
		}
		return nil, &DeniedError{Status: resp.StatusCode, Message: string(data)}
	}
	var r Response
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	return parseResponse(r, key)
}

// DeniedError is a refusal from the issuer.
type DeniedError struct {
	Status  int
	Message string
}

func (e *DeniedError) Error() string {
	return fmt.Sprintf("issuer refused (HTTP %d): %s", e.Status, e.Message)
}

// parseResponse checks the response before trusting it: the chain must
// verify against the returned bundle, carry exactly one SPIFFE ID, and be
// for the key this process generated.
func parseResponse(r Response, key *ecdsa.PrivateKey) (*SVID, error) {
	chain, err := parseCerts([]byte(r.SVIDPEM))
	if err != nil || len(chain) == 0 {
		return nil, fmt.Errorf("parse SVID: %v", err)
	}
	bundle, err := parseCerts([]byte(r.BundlePEM))
	if err != nil || len(bundle) == 0 {
		return nil, fmt.Errorf("parse bundle: %v", err)
	}
	leaf := chain[0]
	if !key.PublicKey.Equal(leaf.PublicKey) {
		return nil, errors.New("issued certificate is not for this process's key")
	}
	if len(leaf.URIs) != 1 {
		return nil, fmt.Errorf("issued certificate has %d URI SANs, want 1", len(leaf.URIs))
	}
	id, err := spiffeid.FromURL(leaf.URIs[0])
	if err != nil {
		return nil, err
	}
	if id.String() != r.SPIFFEID {
		return nil, fmt.Errorf("response names %s but certificate says %s", r.SPIFFEID, id)
	}
	roots := x509.NewCertPool()
	for _, c := range bundle {
		roots.AddCert(c)
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return nil, fmt.Errorf("issued certificate does not verify: %w", err)
	}
	return &SVID{ID: id, Chain: chain, Key: key, Bundle: bundle, ExpiresAt: leaf.NotAfter}, nil
}

func parseCerts(data []byte) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	for {
		var block *pem.Block
		block, data = pem.Decode(data)
		if block == nil {
			return out, nil
		}
		if block.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("unexpected PEM block %q", block.Type)
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
}

// WriteFiles writes svid.pem (chain), svid.key (0600) and bundle.pem to dir.
func (s *SVID) WriteFiles(dir string) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(s.Key)
	if err != nil {
		return err
	}
	var chain, bundle []byte
	for _, c := range s.Chain {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	for _, c := range s.Bundle {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{"svid.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600},
		{"svid.pem", chain, 0o644},
		{"bundle.pem", bundle, 0o644},
	} {
		if err := os.WriteFile(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return err
		}
	}
	return nil
}
