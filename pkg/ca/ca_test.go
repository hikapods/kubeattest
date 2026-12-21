package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

const td = "cluster.local"

func newCA(t *testing.T) (*Authority, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "ca")
	a, err := Init(dir, td)
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	return a, dir
}

func mustID(t *testing.T, s string) spiffeid.ID {
	t.Helper()
	id, err := spiffeid.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// csrFor builds a CSR signed by key, asking for whatever names tmpl lists.
func csrFor(t *testing.T, key crypto.Signer, tmpl *x509.CertificateRequest) []byte {
	t.Helper()
	if tmpl == nil {
		tmpl = &x509.CertificateRequest{}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}
	return der
}

func p256(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// verify checks chain against a's root the way a relying party would.
func verify(a *Authority, chain []*x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(a.Root())
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	_, err := chain[0].Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inter,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	return err
}

func TestSignIssuesVerifiableShortLivedSVID(t *testing.T) {
	a, _ := newCA(t)
	id := mustID(t, "spiffe://cluster.local/ns/default/agent/summarizer")
	key := p256(t)

	chain, err := a.Sign(csrFor(t, key, nil), id, 5*time.Minute)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	if err := verify(a, chain); err != nil {
		t.Fatalf("chain does not verify against the root: %v", err)
	}
	leaf := chain[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != id.String() {
		t.Errorf("leaf URIs = %v, want exactly [%s]", leaf.URIs, id)
	}
	if leaf.IsCA {
		t.Error("leaf is a CA")
	}
	if got := leaf.NotAfter.Sub(leaf.NotBefore); got != 5*time.Minute+backdate {
		t.Errorf("leaf lifetime = %s, want %s (ttl plus %s backdate)", got, 5*time.Minute+backdate, backdate)
	}
	if !key.PublicKey.Equal(leaf.PublicKey) {
		t.Error("leaf public key is not the CSR's key")
	}
}

func TestSignIgnoresEverythingTheCSRAsksFor(t *testing.T) {
	a, _ := newCA(t)
	id := mustID(t, "spiffe://cluster.local/ns/default/agent/summarizer")
	other, _ := url.Parse("spiffe://cluster.local/ns/kube-system/agent/admin")
	csr := csrFor(t, p256(t), &x509.CertificateRequest{
		Subject:        pkix.Name{CommonName: "admin"},
		DNSNames:       []string{"kubernetes.default.svc"},
		EmailAddresses: []string{"admin@example.com"},
		IPAddresses:    []net.IP{net.ParseIP("10.0.0.1")},
		URIs:           []*url.URL{other},
	})

	chain, err := a.Sign(csr, id, 5*time.Minute)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	leaf := chain[0]
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != id.String() {
		t.Errorf("leaf URIs = %v, want exactly [%s]", leaf.URIs, id)
	}
	if len(leaf.DNSNames)+len(leaf.EmailAddresses)+len(leaf.IPAddresses) != 0 || leaf.Subject.CommonName != "" {
		t.Errorf("leaf carries names from the CSR: subject %q DNS %v email %v IP %v",
			leaf.Subject.CommonName, leaf.DNSNames, leaf.EmailAddresses, leaf.IPAddresses)
	}
}

func TestSignRejects(t *testing.T) {
	a, _ := newCA(t)
	id := mustID(t, "spiffe://cluster.local/ns/default/agent/summarizer")
	good := csrFor(t, p256(t), nil)

	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-5] ^= 0xff // inside the signature

	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)

	cases := []struct {
		name string
		csr  []byte
		id   spiffeid.ID
		ttl  time.Duration
		want string
	}{
		{"other trust domain", good, mustID(t, "spiffe://evil.example/ns/x"), 5 * time.Minute, "trust domain"},
		{"zero ttl", good, id, 0, "ttl"},
		{"ttl above max", good, id, MaxTTL + time.Second, "ttl"},
		{"not a CSR", []byte("garbage"), id, 5 * time.Minute, "parse CSR"},
		{"bad CSR signature", tampered, id, 5 * time.Minute, ""},
		{"P-384 key", csrFor(t, p384, nil), id, 5 * time.Minute, "P-256"},
		{"Ed25519 key", csrFor(t, edKey, nil), id, 5 * time.Minute, "P-256"},
	}
	for _, c := range cases {
		_, err := a.Sign(c.csr, c.id, c.ttl)
		if err == nil {
			t.Errorf("%s: Sign succeeded, want an error", c.name)
		} else if c.want != "" && !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %q does not mention %q", c.name, err, c.want)
		}
	}
}

// The tests below sign directly with the intermediate key, skipping Sign's
// checks, to show the intermediate certificate's constraints hold on their
// own: what a relying party enforces if the issuer is buggy or its key is
// stolen and used elsewhere.

func signRaw(t *testing.T, a *Authority, tmpl *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl.NotBefore, tmpl.NotAfter = now.Add(-time.Minute), now.Add(time.Hour)
	tmpl.BasicConstraintsValid = true
	if tmpl.KeyUsage == 0 {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	c, err := createCert(tmpl, a.Intermediate(), pub, a.key)
	if err != nil {
		t.Fatalf("createCert: %v", err)
	}
	return c
}

func TestIntermediateConstraintsHoldWithoutSign(t *testing.T) {
	a, _ := newCA(t)
	pub := &p256(t).PublicKey
	otherTD, _ := url.Parse("spiffe://evil.example/ns/x")
	ours, _ := url.Parse("spiffe://cluster.local/ns/default/agent/a")

	cases := map[string]*x509.Certificate{
		"URI in another trust domain": {URIs: []*url.URL{otherTD}},
		"DNS name":                    {URIs: []*url.URL{ours}, DNSNames: []string{"kubernetes.default.svc"}},
		"email address":               {URIs: []*url.URL{ours}, EmailAddresses: []string{"admin@example.com"}},
		"IP address":                  {URIs: []*url.URL{ours}, IPAddresses: []net.IP{net.ParseIP("10.0.0.1")}},
	}
	for name, tmpl := range cases {
		leaf := signRaw(t, a, tmpl, pub)
		err := verify(a, []*x509.Certificate{leaf, a.Intermediate()})
		if !isInvalidReason(err, x509.CANotAuthorizedForThisName) {
			t.Errorf("%s: verify error = %v, want CANotAuthorizedForThisName", name, err)
		}
	}

	// Control: an in-domain URI-only leaf signed the same raw way verifies,
	// so the failures above are the constraints, not signRaw.
	leaf := signRaw(t, a, &x509.Certificate{URIs: []*url.URL{ours}}, pub)
	if err := verify(a, []*x509.Certificate{leaf, a.Intermediate()}); err != nil {
		t.Errorf("control: in-domain URI leaf did not verify: %v", err)
	}
}

func TestIntermediateCannotCreateSubCA(t *testing.T) {
	a, _ := newCA(t)
	subKey := p256(t)
	sub := signRaw(t, a, &x509.Certificate{
		Subject:  pkix.Name{CommonName: "rogue sub-CA"},
		IsCA:     true,
		KeyUsage: x509.KeyUsageCertSign,
	}, &subKey.PublicKey)

	ours, _ := url.Parse("spiffe://cluster.local/ns/default/agent/a")
	now := time.Now()
	leaf, err := createCert(&x509.Certificate{
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		URIs:                  []*url.URL{ours},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}, sub, &p256(t).PublicKey, subKey)
	if err != nil {
		t.Fatal(err)
	}
	err = verify(a, []*x509.Certificate{leaf, sub, a.Intermediate()})
	if !isInvalidReason(err, x509.TooManyIntermediates) {
		t.Errorf("verify error = %v, want TooManyIntermediates (path length)", err)
	}
}

func TestLoadNeedsNoRootKey(t *testing.T) {
	a, dir := newCA(t)
	if err := os.Remove(filepath.Join(dir, RootKeyFile)); err != nil {
		t.Fatal(err)
	}
	b, err := Load(dir)
	if err != nil {
		t.Fatalf("Load without root.key: %v", err)
	}
	if b.TrustDomain() != td || !b.Root().Equal(a.Root()) || !b.Intermediate().Equal(a.Intermediate()) {
		t.Error("loaded CA differs from the one Init created")
	}
	chain, err := b.Sign(csrFor(t, p256(t), nil), mustID(t, "spiffe://cluster.local/ns/default/agent/a"), time.Minute)
	if err != nil {
		t.Fatalf("Sign after Load: %v", err)
	}
	if err := verify(a, chain); err != nil {
		t.Errorf("chain from loaded CA does not verify: %v", err)
	}
}

func TestInitFilePermissionsAndNoOverwrite(t *testing.T) {
	_, dir := newCA(t)
	for _, f := range []string{RootKeyFile, IntermediateKeyFile} {
		info, err := os.Stat(filepath.Join(dir, f))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Errorf("%s mode = %o, want 600", f, info.Mode().Perm())
		}
	}
	if _, err := Init(dir, td); err == nil {
		t.Error("Init over an existing CA succeeded, want a refusal")
	}
}

func TestLoadRejectsMismatchedKey(t *testing.T) {
	_, dir := newCA(t)
	_, other := newCA(t)
	data, err := os.ReadFile(filepath.Join(other, IntermediateKeyFile))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, IntermediateKeyFile), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(dir); err == nil {
		t.Error("Load with another CA's intermediate key succeeded, want an error")
	}
}

func isInvalidReason(err error, reason x509.InvalidReason) bool {
	var inv x509.CertificateInvalidError
	return errors.As(err, &inv) && inv.Reason == reason
}
