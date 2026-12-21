//go:build linux

// Command threadreader is like test/fixtures/testbin/reader, except it
// opens the file from a second OS thread rather than the main one. It
// exists to test that kubeattest's approval applies to the whole approved
// process, not just to the thread that called exec.
//
// The main goroutine is locked to the main thread in init, and the reading
// goroutine locks itself to its own thread, so it cannot run on the main
// thread. It still checks: if the read ran on the main thread (tid == pid)
// the run is invalid and it exits 3 instead of reporting a result.
package main

import (
	"fmt"
	"os"
	"runtime"
	"syscall"
)

func init() { runtime.LockOSThread() }

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: threadreader <path>")
		os.Exit(2)
	}

	type result struct {
		data []byte
		tid  int
		err  error
	}
	ch := make(chan result)
	go func() {
		runtime.LockOSThread()
		data, err := os.ReadFile(os.Args[1])
		ch <- result{data: data, tid: syscall.Gettid(), err: err}
	}()
	r := <-ch

	if r.tid == os.Getpid() {
		fmt.Fprintln(os.Stderr, "read ran on the main thread; this run does not test what it claims to")
		os.Exit(3)
	}
	if r.err != nil {
		fmt.Fprintln(os.Stderr, r.err)
		os.Exit(1)
	}
	os.Stdout.Write(r.data)
}
