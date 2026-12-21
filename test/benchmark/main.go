//go:build integration

// Command benchmark measures open(2) latency on a protected token path with
// kubeattest's enforcer detached vs attached, for an approved binary (open
// allowed) and a rogue one (open denied when the enforcer is attached). It
// needs root and a kernel with BPF LSM active, so like test/integration it
// only builds with -tags integration; run it via `make bench` inside the
// Lima VM.
//
// Method, per repetition:
//   - off: no kubeattest programs attached; run the approved and rogue
//     openbench builds (both opens succeed -- nothing is enforcing)
//   - on:  LoadAndAttach, register the approved build for this process's
//     cgroup and the token, drain the audit ring buffer exactly as
//     `kubeattest run` does, run both builds (approved: allowed; rogue:
//     EPERM), then detach and remove the policy
//
// The off/on order alternates between repetitions so slow drift in the VM
// does not systematically favor either side. Each openbench run is a fresh
// exec (so check_exec tags it for real) that times every open+close
// individually; see test/fixtures/testbin/openbench.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/cilium/ebpf"

	"github.com/hikapods/kubeattest/pkg/enforcer"
	"github.com/hikapods/kubeattest/pkg/identity"
)

type config struct {
	key      string
	label    string
	enforced bool
	approved bool
}

var configs = []config{
	{"approved-off", "approved binary, enforcer off", false, true},
	{"approved-on", "approved binary, enforcer on (open allowed)", true, true},
	{"rogue-off", "rogue binary, enforcer off", false, false},
	{"rogue-on", "rogue binary, enforcer on (open denied, EPERM)", true, false},
}

func main() {
	reps := flag.Int("reps", 20, "repetitions per configuration (each is a fresh exec)")
	n := flag.Int("n", 20000, "timed opens per repetition")
	warmup := flag.Int("warmup", 1000, "untimed warm-up opens per repetition")
	out := flag.String("out", "", "write the Markdown report here as well as stdout")
	flag.Parse()

	if err := run(*reps, *n, *warmup, *out); err != nil {
		fmt.Fprintln(os.Stderr, "benchmark:", err)
		os.Exit(1)
	}
}

func run(reps, n, warmup int, out string) error {
	if os.Geteuid() != 0 {
		return errors.New("must run as root (loads BPF LSM programs)")
	}
	if reps < 10 {
		return fmt.Errorf("-reps %d: use at least 10", reps)
	}
	// Another attached enforcer would make "off" not actually off.
	if err := exec.Command("pgrep", "-f", "kubeattest run").Run(); err == nil {
		return errors.New("a `kubeattest run` enforcer is running; stop it first so the 'off' runs are really unenforced")
	}

	work, err := os.MkdirTemp("", "kubeattest-bench-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(work)

	approvedBin, err := buildOpenbench(work, "approved-openbench")
	if err != nil {
		return err
	}
	rogueBin, err := buildOpenbench(work, "rogue-openbench")
	if err != nil {
		return err
	}

	// The token lives on tmpfs behind a kubelet-style atomic-writer symlink
	// farm, as a real projected service-account token does; the workers
	// open the stable symlink path, policy holds the resolved path.
	stablePath, err := writeTokenLayout()
	if err != nil {
		return err
	}
	defer os.RemoveAll(filepath.Dir(filepath.Dir(stablePath)))

	resolvedPath, err := identity.ResolveContainerPath(os.Getpid(), stablePath)
	if err != nil {
		return err
	}
	cgroupID, err := identity.CgroupIDForPID(os.Getpid())
	if err != nil {
		return err
	}
	dev, ino, err := identity.StatDevIno(approvedBin)
	if err != nil {
		return err
	}
	tokenDev, tokenIno, err := identity.StatDevIno(resolvedPath)
	if err != nil {
		return err
	}
	policy := enforcer.Policy{BinaryDev: dev, BinaryIno: ino, TokenDev: tokenDev, TokenIno: tokenIno, TokenPath: resolvedPath}

	samples := map[string][]int64{}
	repMeans := map[string][]float64{}
	record := func(key string, s []int64) {
		samples[key] = append(samples[key], s...)
		repMeans[key] = append(repMeans[key], mean(s))
	}

	runOff := func() error {
		for _, c := range []struct {
			key, bin string
		}{{"approved-off", approvedBin}, {"rogue-off", rogueBin}} {
			s, err := runWorker(c.bin, stablePath, n, warmup, "allow")
			if err != nil {
				return fmt.Errorf("%s: %w", c.key, err)
			}
			record(c.key, s)
		}
		return nil
	}
	runOn := func() error {
		e, err := enforcer.LoadAndAttach()
		if err != nil {
			return err
		}
		defer e.Close()
		defer unregister(cgroupID)
		go func() {
			for range e.Events() { // drain, as `kubeattest run` would
			}
		}()
		if err := enforcer.RegisterPolicy(cgroupID, policy); err != nil {
			return err
		}
		for _, c := range []struct {
			key, bin, expect string
		}{{"approved-on", approvedBin, "allow"}, {"rogue-on", rogueBin, "deny"}} {
			s, err := runWorker(c.bin, stablePath, n, warmup, c.expect)
			if err != nil {
				return fmt.Errorf("%s: %w", c.key, err)
			}
			record(c.key, s)
		}
		return nil
	}

	started := time.Now()
	for r := 0; r < reps; r++ {
		first, second := runOff, runOn
		if r%2 == 1 {
			first, second = runOn, runOff
		}
		if err := first(); err != nil {
			return fmt.Errorf("rep %d: %w", r+1, err)
		}
		if err := second(); err != nil {
			return fmt.Errorf("rep %d: %w", r+1, err)
		}
		fmt.Fprintf(os.Stderr, "rep %d/%d done\n", r+1, reps)
	}
	elapsed := time.Since(started)

	report := buildReport(reps, n, warmup, elapsed, samples, repMeans)
	fmt.Print(report)
	if out != "" {
		return os.WriteFile(out, []byte(report), 0o644)
	}
	return nil
}

func buildOpenbench(dir, name string) (string, error) {
	out := filepath.Join(dir, name)
	cmd := exec.Command("go", "build", "-o", out, "./test/fixtures/testbin/openbench")
	if b, err := cmd.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build %s: %v\n%s", name, err, b)
	}
	return out, nil
}

func writeTokenLayout() (string, error) {
	root, err := os.MkdirTemp("/dev/shm", "kubeattest-bench-token-")
	if err != nil {
		return "", err
	}
	sa := filepath.Join(root, "serviceaccount")
	ts := "..2026_01_01_00_00_00.000000001"
	if err := os.MkdirAll(filepath.Join(sa, ts), 0o755); err != nil {
		return "", err
	}
	// Roughly JWT-sized; the content is never read, only opened.
	if err := os.WriteFile(filepath.Join(sa, ts, "token"), []byte(strings.Repeat("x", 1024)), 0o644); err != nil {
		return "", err
	}
	if err := os.Symlink(ts, filepath.Join(sa, "..data")); err != nil {
		return "", err
	}
	if err := os.Symlink("..data/token", filepath.Join(sa, "token")); err != nil {
		return "", err
	}
	return filepath.Join(sa, "token"), nil
}

func runWorker(bin, path string, n, warmup int, expect string) ([]int64, error) {
	cmd := exec.Command(bin, "-path", path, "-n", strconv.Itoa(n), "-warmup", strconv.Itoa(warmup), "-expect", expect)
	cmd.Stderr = os.Stderr
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	s := make([]int64, 0, n)
	sc := bufio.NewScanner(stdout)
	for sc.Scan() {
		v, err := strconv.ParseInt(sc.Text(), 10, 64)
		if err != nil {
			return nil, err
		}
		s = append(s, v)
	}
	if err := cmd.Wait(); err != nil {
		return nil, fmt.Errorf("%s -expect %s: %w", filepath.Base(bin), expect, err)
	}
	if len(s) != n {
		return nil, fmt.Errorf("%s: got %d samples, want %d", filepath.Base(bin), len(s), n)
	}
	return s, nil
}

func unregister(cgroupID uint64) {
	m, err := ebpf.LoadPinnedMap(filepath.Join(enforcer.PinDir, "policy_map"), nil)
	if err != nil {
		return
	}
	defer m.Close()
	_ = m.Delete(cgroupID)
}

func mean(s []int64) float64 {
	var sum float64
	for _, v := range s {
		sum += float64(v)
	}
	return sum / float64(len(s))
}

func stddev(xs []float64) float64 {
	var m float64
	for _, x := range xs {
		m += x
	}
	m /= float64(len(xs))
	var ss float64
	for _, x := range xs {
		ss += (x - m) * (x - m)
	}
	return math.Sqrt(ss / float64(len(xs)-1))
}

// percentile uses nearest-rank on a sorted copy.
func percentile(sorted []int64, p float64) int64 {
	rank := int(math.Ceil(p/100*float64(len(sorted)))) - 1
	if rank < 0 {
		rank = 0
	}
	return sorted[rank]
}

type stats struct {
	mean, sdRepMean float64
	p50, p99        int64
	count           int
}

func summarize(s []int64, repMeans []float64) stats {
	sorted := append([]int64(nil), s...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i] < sorted[j] })
	return stats{
		mean:      mean(s),
		sdRepMean: stddev(repMeans),
		p50:       percentile(sorted, 50),
		p99:       percentile(sorted, 99),
		count:     len(s),
	}
}

func pct(on, off float64) string {
	return fmt.Sprintf("%+.1f%%", (on-off)/off*100)
}

func buildReport(reps, n, warmup int, elapsed time.Duration, samples map[string][]int64, repMeans map[string][]float64) string {
	st := map[string]stats{}
	for _, c := range configs {
		st[c.key] = summarize(samples[c.key], repMeans[c.key])
	}

	var b strings.Builder
	fmt.Fprintf(&b, "### open() latency on the token path, enforcer off vs on\n\n")
	fmt.Fprintf(&b, "%d repetitions x %d timed opens each (%d warm-up opens discarded per repetition); %d samples per row. Wall time %s.\n\n",
		reps, n, warmup, reps*n, elapsed.Round(time.Second))
	b.WriteString("| Configuration | Mean (ns) | SD of per-rep means (ns) | p50 (ns) | p99 (ns) |\n")
	b.WriteString("|---|---:|---:|---:|---:|\n")
	for _, c := range configs {
		s := st[c.key]
		fmt.Fprintf(&b, "| %s | %.0f | %.0f | %d | %d |\n", c.label, s.mean, s.sdRepMean, s.p50, s.p99)
	}
	b.WriteString("\n| Overhead (on vs off) | Mean | p50 | p99 |\n|---|---:|---:|---:|\n")
	for _, pair := range [][3]string{
		{"allowed open (approved binary)", "approved-on", "approved-off"},
		{"denied open (rogue binary)", "rogue-on", "rogue-off"},
	} {
		on, off := st[pair[1]], st[pair[2]]
		fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", pair[0],
			pct(on.mean, off.mean), pct(float64(on.p50), float64(off.p50)), pct(float64(on.p99), float64(off.p99)))
	}
	b.WriteString("\nTimed region: one `open(O_RDONLY)` of the stable `token` symlink path (resolved through `..data` on tmpfs) plus `close()` when the open succeeded, measured with Go's monotonic clock in a single OS-thread-pinned process. The rogue binary's \"off\" row is an ordinary successful open+close; its \"on\" row is an open that fails with EPERM and needs no close.\n\n")

	b.WriteString("#### Environment (captured by the benchmark at run time)\n\n```\n")
	b.WriteString(environment())
	b.WriteString("```\n")
	return b.String()
}

func environment() string {
	var b strings.Builder
	cmdOut := func(name string, args ...string) string {
		o, err := exec.Command(name, args...).Output()
		if err != nil {
			return "(unavailable: " + err.Error() + ")"
		}
		return strings.TrimSpace(string(o))
	}
	fileLine := func(path, prefix string) string {
		data, err := os.ReadFile(path)
		if err != nil {
			return "(unavailable)"
		}
		for _, l := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(l, prefix) {
				return strings.TrimSpace(strings.TrimPrefix(l, prefix))
			}
		}
		return "(not found)"
	}
	fmt.Fprintf(&b, "kernel:        %s\n", cmdOut("uname", "-srm"))
	fmt.Fprintf(&b, "os:            %s\n", strings.Trim(fileLine("/etc/os-release", "PRETTY_NAME="), `"`))
	fmt.Fprintf(&b, "active LSMs:   %s\n", strings.TrimSpace(readFile("/sys/kernel/security/lsm")))
	fmt.Fprintf(&b, "virtualization:%s\n", " "+cmdOut("systemd-detect-virt"))
	fmt.Fprintf(&b, "vCPUs:         %s\n", cmdOut("nproc"))
	fmt.Fprintf(&b, "memory:        %s\n", fileLine("/proc/meminfo", "MemTotal:"))
	for _, l := range strings.Split(cmdOut("lscpu"), "\n") {
		for _, k := range []string{"Architecture:", "Vendor ID:", "Model name:", "BogoMIPS:"} {
			if strings.HasPrefix(l, k) {
				fmt.Fprintf(&b, "lscpu %s\n", strings.Join(strings.Fields(l), " "))
			}
		}
	}
	fmt.Fprintf(&b, "go:            %s\n", runtime.Version())
	return b.String()
}

func readFile(p string) string {
	d, err := os.ReadFile(p)
	if err != nil {
		return "(unavailable)"
	}
	return string(d)
}
