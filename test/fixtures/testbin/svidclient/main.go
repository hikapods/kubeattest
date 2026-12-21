//go:build linux

// Command svidclient asks the kubeattest issuer for an SVID. The
// integration tests run it inside scratch cgroups, because the issuer
// decides who you are from your cgroup, not from anything you send.
//
//	svidclient fetch <socket>
//	    Fetch once. Prints {"spiffe_id":..,"expires_at":..} and exits 0;
//	    exits 3 if the issuer refuses, 1 on any other error.
//
//	svidclient handoff <socket>
//	    Connect, start a child that inherits the connection, print
//	    "connector=<pid>" and exit. The child waits for a line on stdin,
//	    then sends the request over the inherited connection and reports
//	    like fetch. This is the shape of a PID-reuse attack on the issuer:
//	    the request arrives after the process that connected is gone.
//
//	svidclient bench <socket> <n>
//	    Fetch n times sequentially; print each fetch's duration in
//	    nanoseconds, one per line.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strconv"
	"time"

	"github.com/hikapods/kubeattest/pkg/issuer"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	switch os.Args[1] {
	case "fetch":
		if len(os.Args) != 3 {
			usage()
		}
		report(issuer.Fetch(context.Background(), os.Args[2]))
	case "handoff":
		if len(os.Args) != 3 {
			usage()
		}
		handoff(os.Args[2])
	case "child":
		child()
	case "bench":
		if len(os.Args) != 4 {
			usage()
		}
		n, err := strconv.Atoi(os.Args[3])
		if err != nil {
			usage()
		}
		bench(os.Args[2], n)
	default:
		usage()
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, "usage: svidclient fetch|handoff <socket> | bench <socket> <n>")
	os.Exit(2)
}

func report(svid *issuer.SVID, err error) {
	var denied *issuer.DeniedError
	switch {
	case errors.As(err, &denied):
		fmt.Printf("denied: %s\n", denied.Message)
		os.Exit(3)
	case err != nil:
		fmt.Printf("error: %v\n", err)
		os.Exit(1)
	}
	out, _ := json.Marshal(map[string]any{"spiffe_id": svid.ID.String(), "expires_at": svid.ExpiresAt})
	fmt.Println(string(out))
}

func handoff(socket string) {
	c, err := net.Dial("unix", socket)
	if err != nil {
		fmt.Printf("error: %v\n", err)
		os.Exit(1)
	}
	f, err := c.(*net.UnixConn).File()
	if err != nil {
		fmt.Printf("error: %v\n", err)
		os.Exit(1)
	}
	cmd := exec.Command("/proc/self/exe", "child")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	cmd.ExtraFiles = []*os.File{f} // fd 3 in the child
	if err := cmd.Start(); err != nil {
		fmt.Printf("error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("connector=%d\n", os.Getpid())
	// Exit without waiting: the child keeps the connection.
}

func child() {
	if _, err := bufio.NewReader(os.Stdin).ReadString('\n'); err != nil {
		fmt.Printf("error: read go signal: %v\n", err)
		os.Exit(1)
	}
	c, err := net.FileConn(os.NewFile(3, "inherited-conn"))
	if err != nil {
		fmt.Printf("error: %v\n", err)
		os.Exit(1)
	}
	report(issuer.FetchOverConn(context.Background(), c))
}

func bench(socket string, n int) {
	for i := 0; i < n; i++ {
		start := time.Now()
		if _, err := issuer.Fetch(context.Background(), socket); err != nil {
			fmt.Fprintf(os.Stderr, "fetch %d: %v\n", i, err)
			os.Exit(1)
		}
		fmt.Println(time.Since(start).Nanoseconds())
	}
}
