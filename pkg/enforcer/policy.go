// Package enforcer loads the BPF LSM programs (bpf/enforcer.bpf.c), registers
// policy, and consumes the audit event stream they produce.
//
// This file (policy.go) contains only pure, host-testable logic: Go-side mirrors
// of the structs in bpf/common.h, and encode/decode functions for them. It has
// no dependency on cilium/ebpf and does not touch the kernel, so it builds and
// tests on any machine, including macOS -- see loader.go for the part that
// actually requires Linux and root.
package enforcer

import (
	"bytes"
	"encoding/binary"
	"fmt"
)

// TokenPathMax matches bpf/common.h's TOKEN_PATH_MAX. Paths must fit, including
// a trailing NUL, within this many bytes.
const TokenPathMax = 256

// Hook identifiers, matching bpf/common.h's HOOK_EXEC / HOOK_FILE_OPEN.
const (
	HookExec     uint8 = 1
	HookFileOpen uint8 = 2
)

// Decision values, matching bpf/common.h's DECISION_ALLOW / DECISION_DENY.
const (
	DecisionAllow uint8 = 0
	DecisionDeny  uint8 = 1
)

// PolicyValue mirrors bpf/common.h's struct policy_value byte-for-byte,
// including the 4-byte pad the C compiler inserts between Dev and Ino to
// align the following u64 -- Go does not infer C struct padding from field
// order, so it must be declared explicitly. policy_test.go asserts this stays
// in sync with the C struct's actual size and field offsets.
type PolicyValue struct {
	Dev       uint32
	_         [4]byte // alignment padding before Ino, matching the C struct
	Ino       uint64
	TokenPath [TokenPathMax]byte
	SHA256    [32]byte
}

// AuditEvent mirrors bpf/common.h's struct audit_event byte-for-byte, including
// the 6-byte trailing pad the C compiler adds so the struct's total size is a
// multiple of its largest member's alignment (8, from the two u64 fields).
type AuditEvent struct {
	CgroupID uint64
	PidTgid  uint64
	Hook     uint8
	Decision uint8
	Path     [TokenPathMax]byte
	_        [6]byte // trailing alignment padding, matching the C struct
}

// byteOrder is the BPF map/ring-buffer encoding on the little-endian targets
// this project supports (ARM64 and x86_64 both qualify) -- bpf2go's "el"
// variant, matching the Lima VM's architecture.
var byteOrder = binary.LittleEndian

// BuildPolicyValue constructs a PolicyValue ready to write into policy_map.
// tokenPath must fit, including its trailing NUL, within TokenPathMax bytes.
func BuildPolicyValue(dev uint32, ino uint64, tokenPath string, sha256 [32]byte) (PolicyValue, error) {
	var v PolicyValue
	if len(tokenPath)+1 > TokenPathMax {
		return v, fmt.Errorf("token path %q is %d bytes, exceeds the %d-byte limit (including the trailing NUL)", tokenPath, len(tokenPath), TokenPathMax-1)
	}
	v.Dev = dev
	v.Ino = ino
	copy(v.TokenPath[:], tokenPath)
	v.SHA256 = sha256
	return v, nil
}

// EncodePolicyValue serializes a PolicyValue for a BPF map Put call.
func EncodePolicyValue(v PolicyValue) ([]byte, error) {
	buf := new(bytes.Buffer)
	if err := binary.Write(buf, byteOrder, v); err != nil {
		return nil, fmt.Errorf("encode policy value: %w", err)
	}
	return buf.Bytes(), nil
}

// DecodeAuditEvent parses one ring-buffer record emitted by either LSM hook.
func DecodeAuditEvent(raw []byte) (AuditEvent, error) {
	var e AuditEvent
	if len(raw) < binary.Size(e) {
		return e, fmt.Errorf("audit event record is %d bytes, want at least %d", len(raw), binary.Size(e))
	}
	if err := binary.Read(bytes.NewReader(raw), byteOrder, &e); err != nil {
		return e, fmt.Errorf("decode audit event: %w", err)
	}
	return e, nil
}

// PathString returns an event's path field as a Go string, trimmed at the
// first NUL byte (the C side writes a fixed-size buffer, not a Go-style
// length-prefixed string).
func (e AuditEvent) PathString() string {
	return cString(e.Path[:])
}

// PathString returns a policy value's token path as a Go string, trimmed at
// the first NUL byte.
func (v PolicyValue) PathString() string {
	return cString(v.TokenPath[:])
}

func cString(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		return string(b[:i])
	}
	return string(b)
}

// HookName returns a human-readable name for a Hook value, for logging.
func HookName(hook uint8) string {
	switch hook {
	case HookExec:
		return "exec"
	case HookFileOpen:
		return "file_open"
	default:
		return fmt.Sprintf("unknown(%d)", hook)
	}
}

// DecisionName returns a human-readable name for a Decision value, for logging.
func DecisionName(decision uint8) string {
	switch decision {
	case DecisionAllow:
		return "allow"
	case DecisionDeny:
		return "deny"
	default:
		return fmt.Sprintf("unknown(%d)", decision)
	}
}
