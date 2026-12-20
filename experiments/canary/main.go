// Command canary replays verified Go module and OCI image downloads on two private HTTP/3 endpoints.
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if err := execute(os.Args[1:]); err != nil {
		log.Fatal(err)
	}
}

func execute(args []string) error {
	if len(args) > 0 && args[0] == "manifest" {
		return imageSizes(args[1:])
	}
	if len(args) == 0 || (args[0] != "serve" && args[0] != "run") {
		return errors.New("expected canary serve, run or manifest")
	}
	f := flag.NewFlagSet(args[0], flag.ContinueOnError)
	stack := f.String("stack", "L", "L for LQUIC, Q for quic-go")
	addr := f.String("addr", "", "numeric host:port for serving or control traffic")
	cache := f.String("cache", "", "dedicated offline module cache")
	var cert, key, ca, name, phases string
	cfg := schedule{}
	f.StringVar(&cfg.application, "application", proxyApp, "goproxy or go-containerregistry")
	if args[0] == "serve" {
		f.StringVar(&cert, "cert", "", "server certificate in PEM")
		f.StringVar(&key, "key", "", "server private key in PEM")
	} else {
		f.StringVar(&ca, "ca", "", "trusted server CA in PEM")
		f.StringVar(&name, "name", "canary.lquic.test", "expected server identity")
		f.StringVar(&cfg.candidate, "candidate", "", "numeric host:port for candidate traffic")
		f.Int64Var(&cfg.start, "start", 0, "absolute start time in Unix seconds")
		f.IntVar(&cfg.rate, "rate", 0, "scheduled module downloads per second")
		f.IntVar(&cfg.workers, "workers", 16, "maximum simultaneous downloads")
		f.BoolVar(&cfg.saturated, "saturate", false, "continuous complete-manifest cycles over both phases")
		f.StringVar(&cfg.samples, "samples", "", "optional new file for per-job CSV records")
		f.StringVar(&phases, "phases", "", "comma-separated duration in seconds:candidate percentage")
	}
	if err := f.Parse(args[1:]); err != nil {
		return err
	}
	if (cfg.application != proxyApp && cfg.application != imageApp) || f.NArg() != 0 || (*stack != "L" && *stack != "Q") || *cache == "" || !validAddr(*addr) {
		return errors.New("expected --stack L|Q, --cache and a unicast --addr IP:port")
	}
	modules, err := manifest(*cache)
	if err != nil {
		return err
	}
	out := json.NewEncoder(os.Stdout)
	if args[0] == "serve" {
		pair, err := tls.LoadX509KeyPair(cert, key)
		if err != nil {
			return err
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
		defer stop()
		return serve(ctx, out, *stack, *addr, *cache, modules, pair, cfg.application)
	}
	if cfg.application == imageApp {
		cfg.pull, err = newPuller(*cache, modules)
		if err != nil {
			return err
		}
	}
	cfg.addr = *addr
	if err := cfg.parse(phases); err != nil {
		return err
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(ca)
	if err != nil {
		return err
	}
	if name == "" || !roots.AppendCertsFromPEM(pem) {
		return errors.New("expected a PEM trust anchor and a TLS server name")
	}
	tlsCfg := &tls.Config{RootCAs: roots, ServerName: name, NextProtos: []string{"h3"}}
	tr := transport(*stack, tlsCfg)
	defer tr.Close()
	if err := cfg.replay(out, *stack, tr, modules); err != nil {
		return fmt.Errorf("replay: %w", err)
	}
	return nil
}

func validAddr(addr string) bool {
	ap, err := netip.ParseAddrPort(addr)
	return err == nil && ap.Port() > 0 && (ap.Addr().IsGlobalUnicast() || ap.Addr().IsLoopback())
}

const requestTimeout = 5 * time.Second
