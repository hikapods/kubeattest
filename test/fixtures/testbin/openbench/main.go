// Command openbench is the measured process for kubeattest's open()-latency
// benchmark (test/benchmark). It times each open(2)+close(2) of one path
// individually and prints one latency in nanoseconds per line on stdout.
//
// Like test/fixtures/testbin/reader, "approved" vs "rogue" is purely a
// matter of which built copy (which dev, inode) gets registered -- the
// benchmark driver builds this source twice.
//
// -expect makes the run self-checking: every timed open must succeed
// (allow) or fail with EPERM (deny), or the process exits non-zero, so a
// misconfigured run can never be reported as a measurement of the wrong
// thing.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"syscall"
	"time"
)

// Lock the main goroutine to the main OS thread. kubeattest's exec hook
// tags approval by pid_tgid, which for the main thread is (pid<<32 | pid);
// an open() issued from any other thread of the same process carries a
// different pid_tgid and would not be recognized as approved. Pinning makes
// sure every timed open comes from the thread check_exec actually tagged.
func init() { runtime.LockOSThread() }

func main() {
	path := flag.String("path", "", "file to open (required)")
	n := flag.Int("n", 20000, "timed iterations")
	warmup := flag.Int("warmup", 1000, "untimed warm-up iterations")
	expect := flag.String("expect", "allow", "allow (every open must succeed) or deny (every open must fail with EPERM)")
	flag.Parse()
	if *path == "" || (*expect != "allow" && *expect != "deny") {
		flag.Usage()
		os.Exit(2)
	}

	samples := make([]int64, 0, *n)
	for i := 0; i < *warmup+*n; i++ {
		start := time.Now()
		fd, err := syscall.Open(*path, syscall.O_RDONLY|syscall.O_CLOEXEC, 0)
		if err == nil {
			syscall.Close(fd)
		}
		elapsed := time.Since(start)

		switch {
		case *expect == "allow" && err != nil:
			fmt.Fprintf(os.Stderr, "iteration %d: expected open to succeed, got %v\n", i, err)
			os.Exit(1)
		case *expect == "deny" && !errors.Is(err, syscall.EPERM):
			fmt.Fprintf(os.Stderr, "iteration %d: expected EPERM, got %v\n", i, err)
			os.Exit(1)
		}
		if i >= *warmup {
			samples = append(samples, elapsed.Nanoseconds())
		}
	}

	w := bufio.NewWriter(os.Stdout)
	for _, s := range samples {
		w.WriteString(strconv.FormatInt(s, 10))
		w.WriteByte('\n')
	}
	w.Flush()
}
