package main

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
)

func TestRegistryHTTP3(t *testing.T) {
	cache, modules := fixtures(t)
	pull, err := newPuller(cache, modules)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	cert := ts.TLS.Certificates[0]
	ts.Close()
	for _, side := range []string{"L", "Q"} {
		t.Run(side, func(t *testing.T) {
			addr, stop := launchApp(t, cache, modules, side, cert, imageApp)
			tr := transport(side, &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h3"}})
			defer tr.Close()
			client := &http.Client{Transport: tr, Timeout: requestTimeout}
			var wg sync.WaitGroup
			for i, m := range modules {
				f, _, err := makeImage(cache, m, i)
				if err != nil {
					t.Fatal(err)
				}
				wg.Go(func() {
					n, err := pull(client, "https://"+addr, i)
					if err != nil || n != f.size || n <= m[2].bytes {
						t.Errorf("pull %d bytes=%d, want=%d: %v", i, n, f.size, err)
					}
				})
			}
			wg.Wait()
			if receipts := stop(); receipts != 8 {
				t.Fatalf("%d receipts for two pulls", receipts)
			}
		})
	}
}
func TestRegistryFixedImage(t *testing.T) {
	cache, modules := fixtures(t)
	reg, err := buildRegistry(cache, modules)
	if err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{"PUT", "POST", "DELETE"} {
		r := httptest.NewRequest(method, "https://canary.lquic.test/v2/lquic/modules/manifests/v0", nil)
		r.ProtoMajor = 3
		r.TLS.NegotiatedProtocol = "h3"
		rec := httptest.NewRecorder()
		reg.ServeHTTP(rec, r)
		if rec.Code != 404 {
			t.Fatalf("unexpected %s response status %d", method, rec.Code)
		}
	}
	if err := os.WriteFile(cache+modules[0][2].path, []byte("changed"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := newPuller(cache, modules); err == nil {
		t.Fatal("accepted changed image source")
	}
}

type replacedLayer struct {
	http.RoundTripper
	path string
}

func (r replacedLayer) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := r.RoundTripper.RoundTrip(req)
	if err == nil && req.URL.Path == r.path {
		original := resp.Body
		changed := &changedReader{ReadCloser: original}
		resp.Body = changed
	}
	return resp, err
}

type changedReader struct {
	io.ReadCloser
	changed bool
}

func (r *changedReader) Read(p []byte) (int, error) {
	n, err := r.ReadCloser.Read(p)
	if n > 0 && !r.changed {
		p[0] ^= 1
		r.changed = true
	}
	return n, err
}
func TestPullRejectsSameSizeChangedLayer(t *testing.T) {
	cache, modules := fixtures(t)
	f, _, err := makeImage(cache, modules[0], 0)
	if err != nil {
		t.Fatal(err)
	}
	pull, err := newPuller(cache, modules)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewTLSServer(http.NotFoundHandler())
	roots := x509.NewCertPool()
	roots.AddCert(ts.Certificate())
	cert := ts.TLS.Certificates[0]
	ts.Close()
	addr, stop := launchApp(t, cache, modules, "L", cert, imageApp)
	tr := transport("L", &tls.Config{RootCAs: roots, ServerName: "127.0.0.1", NextProtos: []string{"h3"}})
	defer tr.Close()
	client := &http.Client{Transport: replacedLayer{tr, "/v2/lquic/modules/blobs/" + f.layer.String()}}
	if n, err := pull(client, "https://"+addr, 0); err == nil || n != 0 {
		t.Fatalf("credited corrupted layer %d %v", n, err)
	}
	if n := stop(); n != 4 {
		t.Fatal(n)
	}
}
