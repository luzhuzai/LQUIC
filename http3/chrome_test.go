package http3

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/qlog"
	"github.com/luzhuzai/LQUIC/server"
)

// Use the browser as an independent client in a disposable profile. A single
// public key is trusted for this run. There is no TCP listener to fall back to.
func TestChromeHTTP3(t *testing.T) {
	browser := os.Getenv("LQUIC_CHROME")
	if browser == "" {
		t.Skip("set LQUIC_CHROME to the headless Chrome or Chromium executable")
	}
	bin, err := exec.LookPath(browser)
	if err != nil {
		t.Fatal(err)
	}
	bin, err = filepath.Abs(bin)
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	cfg := ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}}})
	digest := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
	pin := base64.StdEncoding.EncodeToString(digest[:])
	// Keep the browser startup, QUIC handshake and HTTP request stages
	// distinguishable when a headless process times out on a CI host.
	var events bytes.Buffer
	recorder, err := qlog.New(&events, 256)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := recorder.Close(); err != nil {
			t.Error(err)
		}
		if t.Failed() {
			b := events.Bytes()
			t.Logf("handshake starts=%d completed=%d packets in=%d out=%d lost=%d dropped events=%d",
				bytes.Count(b, []byte("handshake_started")), bytes.Count(b, []byte("handshake_completed")),
				bytes.Count(b, []byte("transport:packet_received")), bytes.Count(b, []byte("transport:packet_sent")),
				bytes.Count(b, []byte("recovery:packet_lost")), recorder.Dropped())
		}
	}()
	q := &lquic.QUICConfig{QLog: recorder}
	if err = lquic.ConfigureVersions(q, lquic.QUICVersion1); err != nil {
		t.Fatal(err)
	}
	ep, err := server.New(server.Config{TLSConfig: cfg, Addr: "127.0.0.1:0", QUICConfig: q})
	if err != nil {
		t.Fatal(err)
	}
	if err = ep.Start(); err != nil {
		t.Fatal(err)
	}
	defer ep.Close()
	addr := ep.Addr().String()
	var mu sync.Mutex
	paths := map[string]bool{}
	peers := map[string]bool{}
	srv := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.NegotiatedProtocol != alpnH3 || r.ProtoMajor != 3 || r.Method != "GET" || r.Host != addr {
			http.Error(w, "invalid browser request", 400)
			return
		}
		mu.Lock()
		peers[r.RemoteAddr] = true
		paths[r.URL.Path] = true
		mu.Unlock()
		w.Header().Set("Cache-Control", "no-store")
		if r.URL.Path == "/" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = io.WriteString(w, `<!doctype html><link rel="icon" href="data:,"><main id="result"></main>`)
			for i := range 4 {
				_, _ = fmt.Fprintf(w, `<script defer src="/%d.js"></script>`, i)
			}
			return
		}
		for i := range 4 {
			if r.URL.Path == fmt.Sprintf("/%d.js", i) {
				w.Header().Set("Content-Type", "application/javascript")
				_, _ = fmt.Fprintf(w, `document.getElementById("result").textContent += "ok%d";`, i)
				return
			}
		}
		http.NotFound(w, r)
	}), cfg, q)
	stopped := make(chan struct{})
	go func() { defer close(stopped); _ = srv.Serve(ep) }()
	defer func() { _ = srv.Close(); <-stopped }()
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, "--headless", "--dump-dom", "--no-first-run", "--no-default-browser-check",
		"--disable-component-update", "--disable-extensions", "--disable-background-networking", "--disable-sync", "--no-proxy-server", "--user-data-dir="+t.TempDir(),
		"--enable-quic", "--origin-to-force-quic-on="+addr, "--ignore-certificate-errors-spki-list="+pin, "https://"+addr+"/")
	cmd.WaitDelay = 2 * time.Second
	started := time.Now()
	output, err := cmd.CombinedOutput()
	mu.Lock()
	defer mu.Unlock()
	t.Logf("browser time=%s requests=%v client addresses=%d HTTP/3 stats=%+v", time.Since(started), paths, len(peers), srv.Stats())
	if err != nil || !strings.Contains(string(output), `<main id="result">ok0ok1ok2ok3</main>`) || len(peers) != 1 || !paths["/"] {
		t.Fatalf("browser HTTP/3 failed: %v\n%.1500s", err, output)
	}
	for i := range 4 {
		if !paths[fmt.Sprintf("/%d.js", i)] {
			t.Fatalf("missing script %d", i)
		}
	}
}
