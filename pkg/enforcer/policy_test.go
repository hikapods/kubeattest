package enforcer

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"testing"
)

// These sizes are computed by hand from bpf/common.h's C struct layout (see the
// comments there and in policy.go) and must stay in sync with it. If someone
// changes a field in either struct without updating the other, this is the test
// that's supposed to catch it -- not a live comparison against the C compiler,
// which would need the whole BPF toolchain, but a guard against silent drift.
const (
	wantPolicyValueSize = 4 + 4 + 8 + 4 + 4 + 8 + TokenPathMax + 32 // dev + pad + ino + token_dev + pad + token_ino + token_path + sha256
	wantAuditEventSize  = 8 + 8 + 1 + 1 + TokenPathMax + 6
)

func TestStructSizesMatchCLayout(t *testing.T) {
	if got := binary.Size(PolicyValue{}); got != wantPolicyValueSize {
		t.Errorf("PolicyValue size = %d, want %d (bpf/common.h's struct policy_value)", got, wantPolicyValueSize)
	}
	if got := binary.Size(AuditEvent{}); got != wantAuditEventSize {
		t.Errorf("AuditEvent size = %d, want %d (bpf/common.h's struct audit_event)", got, wantAuditEventSize)
	}
}

func TestBuildPolicyValueRoundTrips(t *testing.T) {
	sum := sha256.Sum256([]byte("approved-reader"))
	v, err := BuildPolicyValue(Policy{
		BinaryDev: 42,
		BinaryIno: 123456,
		TokenDev:  7,
		TokenIno:  654321,
		TokenPath: "/var/run/secrets/kubernetes.io/serviceaccount/token",
		SHA256:    sum,
	})
	if err != nil {
		t.Fatalf("BuildPolicyValue: %v", err)
	}

	encoded, err := EncodePolicyValue(v)
	if err != nil {
		t.Fatalf("EncodePolicyValue: %v", err)
	}
	if len(encoded) != wantPolicyValueSize {
		t.Fatalf("encoded length = %d, want %d", len(encoded), wantPolicyValueSize)
	}

	if v.Dev != 42 {
		t.Errorf("Dev = %d, want 42", v.Dev)
	}
	if v.Ino != 123456 {
		t.Errorf("Ino = %d, want 123456", v.Ino)
	}
	if v.TokenDev != 7 || v.TokenIno != 654321 {
		t.Errorf("TokenDev, TokenIno = %d, %d, want 7, 654321", v.TokenDev, v.TokenIno)
	}
	// The kernel reads token_dev at byte offset 16 and token_ino at 24 (after
	// dev, 4 bytes pad, ino); check the encoding puts them there.
	if got := byteOrder.Uint32(encoded[16:20]); got != 7 {
		t.Errorf("encoded token_dev at offset 16 = %d, want 7", got)
	}
	if got := byteOrder.Uint64(encoded[24:32]); got != 654321 {
		t.Errorf("encoded token_ino at offset 24 = %d, want 654321", got)
	}
	if got := v.PathString(); got != "/var/run/secrets/kubernetes.io/serviceaccount/token" {
		t.Errorf("PathString() = %q", got)
	}
	if v.SHA256 != sum {
		t.Errorf("SHA256 = %x, want %x", v.SHA256, sum)
	}
}

func TestBuildPolicyValueRejectsOverlongPath(t *testing.T) {
	overlong := make([]byte, TokenPathMax) // exactly at the limit, leaves no room for the NUL
	for i := range overlong {
		overlong[i] = 'a'
	}
	_, err := BuildPolicyValue(Policy{TokenPath: string(overlong)})
	if err == nil {
		t.Fatal("expected an error for a path with no room left for a trailing NUL, got nil")
	}
}

func TestDecodeAuditEvent(t *testing.T) {
	var e AuditEvent
	e.CgroupID = 999
	e.PidTgid = 1<<32 | 7 // pid_tgid packs tgid in the high bits, pid in the low bits
	e.Hook = HookFileOpen
	e.Decision = DecisionDeny
	copy(e.Path[:], "/var/run/secrets/kubernetes.io/serviceaccount/token")

	raw, err := encodeAuditEventForTest(e)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}

	decoded, err := DecodeAuditEvent(raw)
	if err != nil {
		t.Fatalf("DecodeAuditEvent: %v", err)
	}
	if decoded.CgroupID != e.CgroupID || decoded.PidTgid != e.PidTgid {
		t.Errorf("decoded ids = (%d, %d), want (%d, %d)", decoded.CgroupID, decoded.PidTgid, e.CgroupID, e.PidTgid)
	}
	if decoded.Hook != HookFileOpen || decoded.Decision != DecisionDeny {
		t.Errorf("decoded hook/decision = (%d, %d), want (%d, %d)", decoded.Hook, decoded.Decision, HookFileOpen, DecisionDeny)
	}
	if got := decoded.PathString(); got != "/var/run/secrets/kubernetes.io/serviceaccount/token" {
		t.Errorf("PathString() = %q", got)
	}
}

func TestDecodeAuditEventRejectsShortBuffer(t *testing.T) {
	_, err := DecodeAuditEvent([]byte{1, 2, 3})
	if err == nil {
		t.Fatal("expected an error decoding a too-short buffer, got nil")
	}
}

func TestHookAndDecisionNames(t *testing.T) {
	cases := map[uint8]string{HookExec: "exec", HookFileOpen: "file_open"}
	for hook, want := range cases {
		if got := HookName(hook); got != want {
			t.Errorf("HookName(%d) = %q, want %q", hook, got, want)
		}
	}
	if got := DecisionName(DecisionAllow); got != "allow" {
		t.Errorf("DecisionName(allow) = %q", got)
	}
	if got := DecisionName(DecisionDeny); got != "deny" {
		t.Errorf("DecisionName(deny) = %q", got)
	}
}

// encodeAuditEventForTest exists only to build fixtures for TestDecodeAuditEvent:
// production code never needs to *encode* an AuditEvent, only decode one coming
// out of the ring buffer.
func encodeAuditEventForTest(e AuditEvent) ([]byte, error) {
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, byteOrder, e); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
