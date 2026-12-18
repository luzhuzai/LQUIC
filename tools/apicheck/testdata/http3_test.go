package main

import (
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"example.org/upgrade/demotls"
	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
)

// Exercise the installed public API from an external module, with a verified
// certificate and a new UDP listener for each version under test.
func TestHTTP3Consumer(t *testing.T) {
	t.Run("default", func(t *testing.T) { echoHTTP3(t, nil) })
	// Keep the same public configurations across installation, upgrade
	// and rollback. Include the BBRv2 spelling accepted by v0.2.0.
	for _, cc := range []string{"newreno", "cubic", "bbr", "bbr2", "bbrv2"} {
		t.Run(cc, func(t *testing.T) { echoHTTP3(t, &lquic.QUICConfig{CongestionControl: cc}) })
	}
}

func echoHTTP3(t *testing.T, config *lquic.QUICConfig) {
	cert, roots, err := demotls.LoopbackCertificate()
	if err != nil {
		t.Fatal(err)
	}
	cfg := http3.ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{cert}})
	srv := http3.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		if _, err := io.Copy(w, r.Body); err != nil {
			t.Errorf("echo body: %v", err)
		}
	}), cfg, config)
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: cfg, QUICConfig: srv.QUICConfig})
	if err != nil {
		t.Fatal(err)
	}
	if err := ep.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() { defer close(done); _ = srv.Serve(ep) }()
	defer func() { _ = ep.Close(); <-done }()
	tr := http3.NewTransport(&tls.Config{RootCAs: roots}, config)
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	for _, size := range []int{1024, 65536} {
		body := bytes.Repeat([]byte("LQUIC-v3"), size/8)
		url := fmt.Sprintf("https://%s/echo", ep.Addr())
		res, err := client.Post(url, "application/octet-stream", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		got, err := io.ReadAll(io.LimitReader(res.Body, int64(size+1)))
		closeErr := res.Body.Close()
		if err != nil || closeErr != nil || res.ProtoMajor != 3 || res.StatusCode != http.StatusOK || !bytes.Equal(got, body) {
			t.Fatalf("bad response for %d bytes: %s %s, %d bytes, read=%v close=%v", size, res.Proto, res.Status, len(got), err, closeErr)
		}
	}
}
