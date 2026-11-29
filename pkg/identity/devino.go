package identity

import (
	"fmt"
	"syscall"
)

// kernelMinorBits is the width of the minor number in the kernel's internal
// dev_t encoding (include/linux/kdev_t.h: #define MINORBITS 20). This is a
// different bit layout than what userspace stat() exposes via glibc (which
// uses its own, wider interleaved encoding to stay compatible with the old
// 8-bit-major/8-bit-minor format) -- the two encode the same (major, minor)
// pair as different integers. kubeattest's BPF side reads a file's device
// number directly from the kernel's struct super_block (i_sb->s_dev), not
// through glibc, so a policy's dev field must be encoded the kernel's way,
// not userspace's.
const kernelMinorBits = 20

// glibcMajor and glibcMinor implement glibc's bits/sysmacros.h gnu_dev_major
// / gnu_dev_minor bit layout directly, rather than delegating to
// golang.org/x/sys/unix.Major/Minor.
//
// That delegation was tried first and was itself a real bug: unix.Major and
// unix.Minor are GOOS-specific (Linux's implementation matches glibc; the
// one compiled in for GOOS=darwin uses BSD's different major/minor bit
// layout instead). kubeattest's policy-registering `register` subcommand
// only ever runs on the Linux VM, where unix.Major would have been correct
// -- but that made this function's host test suite (which runs on the
// macOS development machine, GOOS=darwin) silently validate the wrong
// algorithm against itself instead of the one that actually runs in
// production. Implementing glibc's fixed bit layout by hand, independent of
// GOOS, is what makes this genuinely host-testable, per the plan's
// host/VM-split testing design.
func glibcMajor(dev uint64) uint32 {
	return uint32((dev&0x00000000000fff00)>>8) | uint32((dev&0xfffff00000000000)>>32)
}

func glibcMinor(dev uint64) uint32 {
	return uint32(dev&0x00000000000000ff) | uint32((dev&0x00000ffffff00000)>>12)
}

// EncodeKernelDev converts a userspace stat(2) dev_t (as Go's syscall.Stat_t
// reports it, glibc-encoded) into the kernel's internal dev_t encoding, so it
// can be compared against what bpf/enforcer.bpf.c reads via
// BPF_CORE_READ(inode, i_sb, s_dev).
//
// This exists because of a real bug, found by actually testing the running
// enforcer, not assumed: userspace's stat() and the kernel's internal
// struct super_block.s_dev encode the same device identity -- confirmed here
// as major 253, minor 1 on the Lima dev VM's root filesystem -- as two
// different integers (64769 vs 265289729). Comparing the raw, unconverted
// userspace value against the kernel's raw value in bpf/enforcer.bpf.c's
// check_exec silently failed every match.
func EncodeKernelDev(userspaceDev uint64) uint32 {
	major := glibcMajor(userspaceDev)
	minor := glibcMinor(userspaceDev)
	return (major << kernelMinorBits) | minor
}

// StatDevIno stats path and returns its device and inode numbers exactly as
// bpf/enforcer.bpf.c's check_exec compares them: Ino as the kernel reports it
// directly (stat(2) and BPF_CORE_READ(inode, i_ino) already agree on this
// value), and Dev converted from glibc's userspace encoding to the kernel's
// internal one via EncodeKernelDev. Both `kubeattest register` and the
// integration test suite need this exact pair for the same reason -- to
// build a policy_value that will actually match what the kernel side reads
// -- so it lives here once rather than being reimplemented at each call site.
func StatDevIno(path string) (dev uint32, ino uint64, err error) {
	var st syscall.Stat_t
	if err := syscall.Stat(path, &st); err != nil {
		return 0, 0, fmt.Errorf("stat %s: %w", path, err)
	}
	return EncodeKernelDev(uint64(st.Dev)), st.Ino, nil
}
