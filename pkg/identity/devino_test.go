package identity

import "testing"

func TestEncodeKernelDevMatchesObservedKernelValue(t *testing.T) {
	// Observed via bpf_printk against the real running enforcer on the Lima
	// dev VM: glibc's stat() reported dev=64769 for a file on major 253,
	// minor 1, while BPF_CORE_READ(inode, i_sb, s_dev) for the *same file*
	// reported 265289729 in the same exec. This is the fixture that
	// EncodeKernelDev exists to convert between -- a regression test against
	// a real, previously-broken case, not a synthetic example.
	const (
		glibcDev  = 64769
		kernelDev = 265289729
	)
	if got := EncodeKernelDev(glibcDev); got != kernelDev {
		t.Errorf("EncodeKernelDev(%d) = %d, want %d (the real kernel-side value observed for this device)", glibcDev, got, kernelDev)
	}
}

// makeGlibcDev builds a glibc-encoded dev_t from (major, minor) using the
// same bits/sysmacros.h gnu_dev_makedev layout that glibcMajor/glibcMinor in
// devino.go decode. It is deliberately NOT golang.org/x/sys/unix.Mkdev: that
// helper is GOOS-specific (BSD layout on darwin, glibc layout on linux), and
// using it here would make this test validate glibcMajor/glibcMinor against
// whichever algorithm happens to match the *build* platform rather than the
// one real Linux stat(2) callers actually produce -- the same bug that made
// EncodeKernelDev's first version pass... on nothing real.
func makeGlibcDev(major, minor uint32) uint64 {
	M := uint64(major)
	m := uint64(minor)
	return (m & 0xff) | ((M & 0xfff) << 8) | ((m & 0xffffff00) << 12) | ((M & 0xfffff000) << 32)
}

func TestEncodeKernelDevRoundTripsMajorMinor(t *testing.T) {
	cases := []struct {
		major, minor uint32
	}{
		{0, 0},
		{253, 1},
		{8, 0},   // a common /dev/sda-family major
		{259, 0}, // nvme-family major, >255 -- exercises glibc's wide-major encoding
	}
	for _, tc := range cases {
		glibcDev := makeGlibcDev(tc.major, tc.minor)
		got := EncodeKernelDev(glibcDev)
		gotMajor, gotMinor := got>>kernelMinorBits, got&((1<<kernelMinorBits)-1)
		if gotMajor != tc.major || gotMinor != tc.minor {
			t.Errorf("major=%d minor=%d: round trip gave major=%d minor=%d", tc.major, tc.minor, gotMajor, gotMinor)
		}
	}
}
