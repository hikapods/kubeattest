// Package preflight checks whether this host can actually load and attach a
// BPF_PROG_TYPE_LSM program, before kubeattest's real enforcer (pkg/enforcer)
// ever tries to. See docs/DEV_ENVIRONMENT.md for what's required and why
// "CONFIG_BPF_LSM=y compiled in" is not the same question as "bpf is active".
package preflight

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/cilium/ebpf/link"
)

// activeLSMPath is where the kernel reports which LSMs are actually active,
// in boot order -- compiled-in support (CONFIG_BPF_LSM=y) is necessary but
// not sufficient; "bpf" must appear here too, which normally requires an
// explicit lsm=... kernel boot parameter. See docs/DEV_ENVIRONMENT.md.
const activeLSMPath = "/sys/kernel/security/lsm"

// CheckLSMBPFSupport reports, with a specific and actionable error for each
// distinct failure mode, whether this host can load and attach the real
// bprm_check_security LSM program kubeattest's enforcer uses. It reuses that
// exact hook (via the generated lsmcheck no-op program, which always returns
// its input unchanged) rather than a different one, so a passing preflight
// check means that specific hook is attachable, not just "BPF LSM in
// general."
func CheckLSMBPFSupport() error {
	if err := checkActiveLSMList(); err != nil {
		return err
	}

	objs, err := loadAndGetObjects()
	if err != nil {
		return classifyLoadError(err)
	}
	defer objs.Close()

	l, err := link.AttachLSM(link.LSMOptions{Program: objs.LsmCheckNoop})
	if err != nil {
		return fmt.Errorf("kernel rejected attaching to the bprm_check_security hook: %w", err)
	}
	defer l.Close()

	return nil
}

func checkActiveLSMList() error {
	data, err := os.ReadFile(activeLSMPath)
	if err != nil {
		return fmt.Errorf("read %s: %w (is this even a Linux host with LSM support?)", activeLSMPath, err)
	}
	active := strings.TrimSpace(string(data))
	for _, name := range strings.Split(active, ",") {
		if name == "bpf" {
			return nil
		}
	}
	return fmt.Errorf(
		"%s does not include \"bpf\" (active LSMs: %q) -- CONFIG_BPF_LSM=y being compiled in is not enough, "+
			"it must also be in the active lsm= boot parameter list; see docs/DEV_ENVIRONMENT.md",
		activeLSMPath, active,
	)
}

func loadAndGetObjects() (*lsmcheckObjects, error) {
	var objs lsmcheckObjects
	if err := loadLsmcheckObjects(&objs, nil); err != nil {
		return nil, err
	}
	return &objs, nil
}

// classifyLoadError turns cilium/ebpf's (often terse) load error into a more
// actionable one for the two failure modes that are easy to hit and easy to
// misdiagnose: missing CAP_BPF/CAP_PERFMON (loading an LSM program needs
// both -- LSM programs fall under is_perfmon_prog_type()), and everything
// else, which is left as the underlying error with its context preserved.
func classifyLoadError(err error) error {
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf(
			"permission denied loading the LSM program: this needs both CAP_BPF and CAP_PERFMON "+
				"(run as root, or grant both capabilities explicitly): %w", err,
		)
	}
	return fmt.Errorf("kernel rejected loading the LSM program (BTF/verifier mismatch?): %w", err)
}
