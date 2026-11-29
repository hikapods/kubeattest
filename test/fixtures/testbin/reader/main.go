// Command reader is a tiny fixture binary for kubeattest's integration tests
// and demo. It opens the file named by its first argument and copies the
// contents to stdout, exiting non-zero on any error -- including an EPERM
// returned by kubeattest's own check_file_open LSM hook, which is exactly
// the behavior the integration suite and demo are checking.
//
// There is deliberately only one source file here, not separate
// "approved"/"rogue" sources: kubeattest's policy keys on a binary's (dev,
// inode) identity, not its code, so two independently built copies of this
// exact same source are already distinguishable to the enforcer -- that's
// the same identity model docs/THREAT_MODEL.md describes, demonstrated
// rather than special-cased away.
package main

import (
	"fmt"
	"io"
	"os"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: reader <path>")
		os.Exit(2)
	}

	f, err := os.Open(os.Args[1])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	defer f.Close()

	if _, err := io.Copy(os.Stdout, f); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
