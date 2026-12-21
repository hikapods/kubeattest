// Package spiffeid builds and validates SPIFFE IDs
// (spiffe://<trust-domain>/<path>), following the SPIFFE ID spec's rules
// for which characters and forms are allowed.
//
// The issuer puts exactly one of these in each certificate it signs, as the
// only URI SAN. Validation is strict on purpose: an ID that passes here is
// the whole identity a relying party sees, so anything ambiguous (ports,
// query strings, "." segments, uppercase trust domains) is rejected rather
// than normalized.
package spiffeid

import (
	"fmt"
	"net/url"
	"strings"
)

// maxLen is the SPIFFE spec's limit on the length of a SPIFFE ID's URI.
const maxLen = 2048

// ID is a validated SPIFFE ID.
type ID struct {
	trustDomain string
	path        string // begins with "/", or is empty
}

// TrustDomain returns the ID's trust domain, e.g. "cluster.local".
func (id ID) TrustDomain() string { return id.trustDomain }

// Path returns the ID's path, e.g. "/ns/default/agent/summarizer".
func (id ID) Path() string { return id.path }

// String returns the ID as a URI string.
func (id ID) String() string { return "spiffe://" + id.trustDomain + id.path }

// URL returns the ID as a *url.URL, the form x509.Certificate.URIs takes.
func (id ID) URL() *url.URL {
	return &url.URL{Scheme: "spiffe", Host: id.trustDomain, Path: id.path}
}

// IsZero reports whether id is the zero ID (never a valid identity).
func (id ID) IsZero() bool { return id.trustDomain == "" }

// Parse validates s as a SPIFFE ID.
func Parse(s string) (ID, error) {
	if len(s) > maxLen {
		return ID{}, fmt.Errorf("SPIFFE ID is %d bytes, longer than the %d-byte limit", len(s), maxLen)
	}
	rest, ok := strings.CutPrefix(s, "spiffe://")
	if !ok {
		return ID{}, fmt.Errorf("SPIFFE ID %q must start with spiffe://", s)
	}
	td, path := rest, ""
	if i := strings.IndexByte(rest, '/'); i >= 0 {
		td, path = rest[:i], rest[i:]
	}
	if err := ValidateTrustDomain(td); err != nil {
		return ID{}, fmt.Errorf("SPIFFE ID %q: %w", s, err)
	}
	if err := validatePath(path); err != nil {
		return ID{}, fmt.Errorf("SPIFFE ID %q: %w", s, err)
	}
	return ID{trustDomain: td, path: path}, nil
}

// FromSegments builds a SPIFFE ID from a trust domain and path segments,
// e.g. FromSegments("cluster.local", "ns", "default", "agent", "summarizer").
func FromSegments(trustDomain string, segments ...string) (ID, error) {
	return Parse("spiffe://" + trustDomain + "/" + strings.Join(segments, "/"))
}

// FromURL validates a URI SAN taken from a certificate.
func FromURL(u *url.URL) (ID, error) {
	if u == nil {
		return ID{}, fmt.Errorf("nil URI")
	}
	return Parse(u.String())
}

// ValidateTrustDomain checks a trust domain name: lowercase letters,
// digits, '.', '-' and '_' only, and not empty. No port, no userinfo.
func ValidateTrustDomain(td string) error {
	if td == "" {
		return fmt.Errorf("trust domain is empty")
	}
	for _, c := range td {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return fmt.Errorf("trust domain %q contains %q; only lowercase letters, digits, '.', '-' and '_' are allowed", td, c)
		}
	}
	return nil
}

// validatePath checks the path: empty, or "/"-separated segments that are
// each non-empty, not "." or "..", and made of letters, digits, '.', '-'
// and '_'. That excludes query strings, fragments and percent-encoding.
func validatePath(path string) error {
	if path == "" {
		return nil
	}
	if path == "/" {
		return fmt.Errorf("path must not be a bare \"/\"")
	}
	for _, seg := range strings.Split(path[1:], "/") {
		switch seg {
		case "":
			return fmt.Errorf("path %q has an empty segment", path)
		case ".", "..":
			return fmt.Errorf("path %q has a %q segment", path, seg)
		}
		for _, c := range seg {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
				return fmt.Errorf("path segment %q contains %q; only letters, digits, '.', '-' and '_' are allowed", seg, c)
			}
		}
	}
	return nil
}
