package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"github.com/hikapods/kubeattest/pkg/ca"
	"github.com/hikapods/kubeattest/pkg/issuer"
	"github.com/hikapods/kubeattest/pkg/registry"
)

const defaultCADir = "/var/lib/kubeattest/ca"

func runCA(args []string) error {
	if len(args) == 0 || args[0] != "init" {
		return fmt.Errorf("usage: kubeattest ca init --trust-domain DOMAIN [--dir DIR]")
	}
	fs := flag.NewFlagSet("ca init", flag.ExitOnError)
	dir := fs.String("dir", defaultCADir, "directory to write the CA to")
	td := fs.String("trust-domain", "", "SPIFFE trust domain, e.g. cluster.local (required)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *td == "" {
		fs.Usage()
		return fmt.Errorf("--trust-domain is required")
	}
	a, err := ca.Init(*dir, *td)
	if err != nil {
		return err
	}
	fmt.Printf("created CA for trust domain %q in %s\n", a.TrustDomain(), *dir)
	fmt.Printf("  root:         %s (valid until %s)\n", filepath.Join(*dir, ca.RootCertFile), a.Root().NotAfter.Format(time.DateOnly))
	fmt.Printf("  intermediate: %s (valid until %s, constrained to spiffe://%s)\n",
		filepath.Join(*dir, ca.IntermediateCertFile), a.Intermediate().NotAfter.Format(time.DateOnly), a.TrustDomain())
	fmt.Printf("move %s off this node: the issuer doesn't need it\n", filepath.Join(*dir, ca.RootKeyFile))
	return nil
}

func runIssuer(args []string) error {
	fs := flag.NewFlagSet("issuer", flag.ExitOnError)
	caDir := fs.String("ca-dir", defaultCADir, "CA directory from `kubeattest ca init`")
	registryDir := fs.String("registry-dir", registry.DefaultDir, "identity registry directory")
	socket := fs.String("socket", issuer.DefaultSocket, "Unix socket to listen on")
	ttl := fs.Duration("ttl", issuer.DefaultTTL, "certificate lifetime")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ttl <= 0 || *ttl > ca.MaxTTL {
		return fmt.Errorf("--ttl must be in (0, %s]", ca.MaxTTL)
	}
	authority, err := ca.Load(*caDir)
	if err != nil {
		return err
	}
	reg, err := registry.Open(*registryDir)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(*socket), 0o755); err != nil {
		return err
	}
	l, err := issuer.Listen(*socket)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	fmt.Fprintf(os.Stderr, "issuing %s SVIDs for spiffe://%s on %s\n", *ttl, authority.TrustDomain(), *socket)
	s := &issuer.Server{CA: authority, Registry: reg, Peer: issuer.PeerFromPidfd, TTL: *ttl}
	return s.Serve(ctx, l)
}

func runSVID(args []string) error {
	if len(args) == 0 || args[0] != "fetch" {
		return fmt.Errorf("usage: kubeattest svid fetch [--socket PATH] --out DIR")
	}
	fs := flag.NewFlagSet("svid fetch", flag.ExitOnError)
	socket := fs.String("socket", issuer.DefaultSocket, "issuer socket")
	out := fs.String("out", "", "directory to write svid.pem, svid.key and bundle.pem to (required)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if *out == "" {
		fs.Usage()
		return fmt.Errorf("--out is required")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	svid, err := issuer.Fetch(ctx, *socket)
	if err != nil {
		return err
	}
	if err := svid.WriteFiles(*out); err != nil {
		return err
	}
	fmt.Printf("%s, valid until %s, written to %s\n", svid.ID, svid.ExpiresAt.Format(time.RFC3339), *out)
	return nil
}
