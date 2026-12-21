package spiffeid

import (
	"strings"
	"testing"
)

func TestParseAccepts(t *testing.T) {
	for _, s := range []string{
		"spiffe://cluster.local/ns/default/agent/summarizer",
		"spiffe://cluster.local",
		"spiffe://example-org_1.test/a.b-c_D",
	} {
		id, err := Parse(s)
		if err != nil {
			t.Errorf("Parse(%q): %v", s, err)
			continue
		}
		if id.String() != s {
			t.Errorf("Parse(%q).String() = %q", s, id.String())
		}
		if got, err := FromURL(id.URL()); err != nil || got != id {
			t.Errorf("FromURL(Parse(%q).URL()) = %v, %v; want the same ID back", s, got, err)
		}
	}
}

func TestParseRejects(t *testing.T) {
	cases := map[string]string{
		"wrong scheme":       "https://cluster.local/ns/default",
		"no scheme":          "cluster.local/ns/default",
		"empty trust domain": "spiffe:///ns/default",
		"uppercase domain":   "spiffe://Cluster.local/ns/default",
		"port":               "spiffe://cluster.local:8443/ns/default",
		"userinfo":           "spiffe://user@cluster.local/ns/default",
		"query":              "spiffe://cluster.local/ns/default?x=1",
		"fragment":           "spiffe://cluster.local/ns/default#x",
		"percent-encoded":    "spiffe://cluster.local/ns/%2e%2e",
		"trailing slash":     "spiffe://cluster.local/ns/default/",
		"bare slash path":    "spiffe://cluster.local/",
		"empty segment":      "spiffe://cluster.local/ns//default",
		"dot segment":        "spiffe://cluster.local/ns/./default",
		"dot-dot segment":    "spiffe://cluster.local/ns/../admin",
		"space in path":      "spiffe://cluster.local/ns/de fault",
		"too long":           "spiffe://cluster.local/" + strings.Repeat("a", maxLen),
	}
	for name, s := range cases {
		if id, err := Parse(s); err == nil {
			t.Errorf("%s: Parse(%q) = %v, want an error", name, s, id)
		}
	}
}

func TestFromSegments(t *testing.T) {
	id, err := FromSegments("cluster.local", "ns", "default", "agent", "summarizer")
	if err != nil {
		t.Fatalf("FromSegments: %v", err)
	}
	if id.String() != "spiffe://cluster.local/ns/default/agent/summarizer" {
		t.Errorf("got %q", id)
	}
	if _, err := FromSegments("cluster.local", "ns", "../admin"); err == nil {
		t.Error("FromSegments with a segment containing \"/..\": want an error")
	}
}
