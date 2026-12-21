// Package ca is kubeattest's certificate authority for agent identities:
// a root CA, one intermediate CA that signs X.509-SVIDs, and the signing
// logic itself.
//
// Two layers decide what a certificate can say:
//
//   - Sign only ever puts one name in a leaf: the SPIFFE ID the caller
//     passes in (which the issuer derives from the requesting process, not
//     from the request). Everything the CSR asks for except its public key
//     is ignored.
//   - The intermediate certificate is constrained, so relying parties
//     enforce the same limits even if signing code is wrong or the
//     intermediate key leaks: URI names only within the trust domain, no
//     DNS/email/IP names at all, and MaxPathLen 0 so it cannot create
//     another CA.
//
// The root key is written to its own file by Init and is never needed
// again by the issuer: Load reads only the intermediate key. It can be
// moved off the node.
package ca

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/hikapods/kubeattest/pkg/spiffeid"
)

const (
	rootValidity         = 10 * 365 * 24 * time.Hour
	intermediateValidity = 90 * 24 * time.Hour
	// backdate absorbs small clock differences between the node and the
	// relying party, so a fresh certificate isn't rejected as not yet valid.
	backdate = 30 * time.Second
	// MaxTTL bounds a leaf's lifetime. Short lifetimes are the revocation
	// strategy: there is no CRL or OCSP, so a stolen certificate is only
	// useful until it expires.
	MaxTTL = time.Hour
)

// File names inside a CA directory.
const (
	RootCertFile         = "root.crt"
	RootKeyFile          = "root.key" // only written by Init; move it off the node
	IntermediateCertFile = "intermediate.crt"
	IntermediateKeyFile  = "intermediate.key"
)

// Authority signs X.509-SVIDs for one trust domain.
type Authority struct {
	trustDomain  string
	root         *x509.Certificate
	intermediate *x509.Certificate
	key          crypto.Signer // the intermediate's private key
	now          func() time.Time
}

// TrustDomain returns the trust domain this authority signs for.
func (a *Authority) TrustDomain() string { return a.trustDomain }

// Root returns the root certificate: the trust anchor relying parties need.
func (a *Authority) Root() *x509.Certificate { return a.root }

// Intermediate returns the intermediate certificate that signs leaves.
func (a *Authority) Intermediate() *x509.Certificate { return a.intermediate }

// Init creates a new root and intermediate CA for trustDomain and writes
// them to dir (created 0700 if needed; key files 0600). It refuses to
// overwrite an existing CA.
func Init(dir, trustDomain string) (*Authority, error) {
	if err := spiffeid.ValidateTrustDomain(trustDomain); err != nil {
		return nil, err
	}
	if _, err := os.Stat(filepath.Join(dir, IntermediateKeyFile)); err == nil {
		return nil, fmt.Errorf("%s already contains a CA; refusing to overwrite it", dir)
	}
	now := time.Now()

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	rootTmpl := &x509.Certificate{
		Subject:               pkix.Name{Organization: []string{"kubeattest"}, CommonName: "kubeattest root CA " + trustDomain},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(rootValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}
	root, err := createCert(rootTmpl, rootTmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create root: %w", err)
	}

	intKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	intTmpl := &x509.Certificate{
		Subject:               pkix.Name{Organization: []string{"kubeattest"}, CommonName: "kubeattest agent issuer " + trustDomain},
		NotBefore:             now.Add(-backdate),
		NotAfter:              now.Add(intermediateValidity),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		// Name constraints (RFC 5280 4.2.1.10), marked critical so a
		// verifier that doesn't understand them must reject the chain.
		PermittedDNSDomainsCritical: true,
		PermittedURIDomains:         []string{trustDomain},
		// An empty excluded DNS/email constraint matches every name of that
		// type, so leaves under this intermediate can carry none.
		ExcludedDNSDomains:     []string{""},
		ExcludedEmailAddresses: []string{""},
		ExcludedIPRanges: []*net.IPNet{
			{IP: net.IPv4zero, Mask: net.CIDRMask(0, 32)},
			{IP: net.IPv6zero, Mask: net.CIDRMask(0, 128)},
		},
	}
	intermediate, err := createCert(intTmpl, root, &intKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create intermediate: %w", err)
	}

	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	for _, f := range []struct {
		name string
		data []byte
		mode os.FileMode
	}{
		{RootCertFile, certPEM(root), 0o644},
		{RootKeyFile, mustKeyPEM(rootKey), 0o600},
		{IntermediateCertFile, certPEM(intermediate), 0o644},
		{IntermediateKeyFile, mustKeyPEM(intKey), 0o600},
	} {
		if err := writeFileAtomic(filepath.Join(dir, f.name), f.data, f.mode); err != nil {
			return nil, err
		}
	}
	return &Authority{trustDomain: trustDomain, root: root, intermediate: intermediate, key: intKey, now: time.Now}, nil
}

// Load reads a CA written by Init. It needs the root certificate, the
// intermediate certificate and the intermediate key -- not the root key.
func Load(dir string) (*Authority, error) {
	root, err := readCert(filepath.Join(dir, RootCertFile))
	if err != nil {
		return nil, err
	}
	intermediate, err := readCert(filepath.Join(dir, IntermediateCertFile))
	if err != nil {
		return nil, err
	}
	key, err := readKey(filepath.Join(dir, IntermediateKeyFile))
	if err != nil {
		return nil, err
	}
	if !publicKeysEqual(key.Public(), intermediate.PublicKey) {
		return nil, errors.New("intermediate key does not match intermediate certificate")
	}
	if err := intermediate.CheckSignatureFrom(root); err != nil {
		return nil, fmt.Errorf("intermediate is not signed by root: %w", err)
	}
	if len(intermediate.PermittedURIDomains) != 1 {
		return nil, fmt.Errorf("intermediate must be constrained to exactly one URI domain, has %v", intermediate.PermittedURIDomains)
	}
	td := intermediate.PermittedURIDomains[0]
	if err := spiffeid.ValidateTrustDomain(td); err != nil {
		return nil, err
	}
	return &Authority{trustDomain: td, root: root, intermediate: intermediate, key: key, now: time.Now}, nil
}

// Sign issues an X.509-SVID for id, valid for ttl, using only the public
// key from csrDER. The CSR's signature is checked (proof that the caller
// holds the private key), and its key must be ECDSA P-256. Its subject,
// SANs and extensions are ignored.
//
// It returns the chain to present: [leaf, intermediate].
func (a *Authority) Sign(csrDER []byte, id spiffeid.ID, ttl time.Duration) ([]*x509.Certificate, error) {
	if id.TrustDomain() != a.trustDomain {
		return nil, fmt.Errorf("refusing to sign %s: this CA signs only for trust domain %q", id, a.trustDomain)
	}
	if ttl <= 0 || ttl > MaxTTL {
		return nil, fmt.Errorf("ttl %s out of range (0, %s]", ttl, MaxTTL)
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("parse CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("CSR signature: %w", err)
	}
	pub, ok := csr.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() {
		return nil, fmt.Errorf("CSR key must be ECDSA P-256, got %T", csr.PublicKey)
	}

	now := a.now()
	notAfter := now.Add(ttl)
	if notAfter.After(a.intermediate.NotAfter) {
		notAfter = a.intermediate.NotAfter
	}
	tmpl := &x509.Certificate{
		NotBefore:             now.Add(-backdate),
		NotAfter:              notAfter,
		URIs:                  []*url.URL{id.URL()},
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}
	leaf, err := createCert(tmpl, a.intermediate, pub, a.key)
	if err != nil {
		return nil, fmt.Errorf("sign leaf: %w", err)
	}
	return []*x509.Certificate{leaf, a.intermediate}, nil
}

// createCert fills in a random serial and the subject key ID, signs, and
// parses the result back.
func createCert(tmpl, parent *x509.Certificate, pub crypto.PublicKey, signer crypto.Signer) (*x509.Certificate, error) {
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber = serial
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	ski := sha256.Sum256(spki)
	tmpl.SubjectKeyId = ski[:20]
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func certPEM(c *x509.Certificate) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
}

// CertsPEM encodes certificates as concatenated PEM blocks.
func CertsPEM(certs []*x509.Certificate) []byte {
	var out []byte
	for _, c := range certs {
		out = append(out, certPEM(c)...)
	}
	return out
}

func mustKeyPEM(k *ecdsa.PrivateKey) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		panic(err) // only fails for unsupported key types
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: no CERTIFICATE PEM block", path)
	}
	return x509.ParseCertificate(block.Bytes)
}

func readKey(path string) (crypto.Signer, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "PRIVATE KEY" {
		return nil, fmt.Errorf("%s: no PRIVATE KEY PEM block", path)
	}
	k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: key type %T cannot sign", path, k)
	}
	return s, nil
}

func publicKeysEqual(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	ea, ok := a.(equaler)
	return ok && ea.Equal(b)
}

// writeFileAtomic writes data to a temp file in the same directory and
// renames it into place, so a reader never sees a partial file.
func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
