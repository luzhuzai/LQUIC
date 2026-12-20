package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"sync"
	"time"

	l "github.com/luzhuzai/LQUIC"
	lh "github.com/luzhuzai/LQUIC/http3"
	ls "github.com/luzhuzai/LQUIC/server"
	q "github.com/quic-go/quic-go"
	qh "github.com/quic-go/quic-go/http3"
)

func lconfig() *l.QUICConfig {
	return &l.QUICConfig{QUICVersion: l.QUICVersion1, Versions: []uint32{l.QUICVersion1}}
}

func qconfig() *q.Config {
	return &q.Config{Versions: []q.Version{q.Version1}}
}

type roundTripper interface {
	http.RoundTripper
	Close() error
}

func transport(stack string, cfg *tls.Config) roundTripper {
	if stack == "L" {
		return lh.NewTransport(cfg, lconfig())
	}
	return &qh.Transport{TLSClientConfig: cfg, QUICConfig: qconfig(), DisableCompression: true}
}

type service interface {
	Shutdown(context.Context) error
	Close() error
}

func serve(ctx context.Context, out *json.Encoder, stack, addr, cache string, modules []module, cert tls.Certificate, application string) error {
	var mu sync.Mutex
	seconds := make(map[int64]int)
	requests := 0
	var app http.Handler
	switch application {
	case proxyApp:
		app = proxy(cache, modules)
	case imageApp:
		var err error
		app, err = buildRegistry(cache, modules)
		if err != nil {
			return err
		}
	default:
		return errors.New("unsupported application")
	}
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seconds[time.Now().Unix()]++
		requests++
		mu.Unlock()
		app.ServeHTTP(w, r)
	})
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h3"}}
	var srv service
	done := make(chan error, 1)
	if stack == "L" {
		s := lh.NewServer(h, cfg, lconfig())
		s.ReadHeaderTimeout = requestTimeout
		s.ReadBodyTimeout = requestTimeout
		ep, err := ls.New(ls.Config{Addr: addr, TLSConfig: cfg, QUICConfig: s.QUICConfig})
		if err != nil {
			return err
		}
		if err = ep.Start(); err != nil {
			return err
		}
		defer ep.Close()
		addr = ep.Addr().String()
		srv = s
		go func() { done <- s.Serve(ep) }()
	} else {
		pc, err := net.ListenPacket("udp", addr)
		if err != nil {
			return err
		}
		defer pc.Close()
		addr = pc.LocalAddr().String()
		s := &qh.Server{Handler: h, TLSConfig: cfg, QUICConfig: qconfig(), ReadHeaderTimeout: requestTimeout}
		srv = s
		go func() { done <- s.Serve(pc) }()
	}
	defer srv.Close()
	if err := out.Encode(map[string]any{"application": application, "ready": true, "addr": addr, "stack": stack}); err != nil {
		return err
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
	}
	drain, cancel := context.WithTimeout(context.Background(), requestTimeout)
	defer cancel()
	if err := srv.Shutdown(drain); err != nil {
		return err
	}
	if err := <-done; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	mu.Lock()
	defer mu.Unlock()
	return out.Encode(map[string]any{"application": application, "stack": stack, "protocol": "h3", "requests": requests, "seconds": seconds})
}
