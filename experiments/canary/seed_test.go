package main

import (
	"archive/tar"
	"bytes"
	"crypto/sha256"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
)

func TestRegistrySeedVisibility(t *testing.T) {
	data := []byte("hello")
	digest, _, err := v1.SHA256(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	seed := &seedBlobs{blobs: make(map[v1.Hash]seedBlob)}
	seed.stage(digest, data)
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)), registry.WithBlobHandler(seed))
	const blobs = "/v2/lquic/modules/blobs/"
	serve := func(method, path, body, subset string, code int) string {
		t.Helper()
		req := httptest.NewRequest(method, path, bytes.NewBufferString(body))
		if subset != "" {
			req.Header.Set("Range", subset)
		}
		dst := httptest.NewRecorder()
		reg.ServeHTTP(dst, req)
		if dst.Code != code {
			t.Fatalf("%s %s: %d %s", method, path, dst.Code, dst.Body.String())
		}
		return dst.Body.String()
	}
	path := blobs + digest.String()
	push := blobs + "uploads/?digest=" + digest.String()
	serve(http.MethodHead, path, "", "", http.StatusNotFound)
	// Read through EOF to propagate the registry's verification failure.
	serve(http.MethodPost, push, "HELLO", "", http.StatusBadRequest)
	serve(http.MethodGet, path, "", "", http.StatusNotFound)
	serve(http.MethodPost, push, "hello", "", http.StatusCreated)
	seed.stage(digest, data)
	serve(http.MethodHead, path, "", "", http.StatusOK)
	if got := serve(http.MethodGet, path, "", "", http.StatusOK); got != "hello" {
		t.Fatal(got)
	}
	if got := serve(http.MethodGet, path, "", "bytes=1-3", http.StatusPartialContent); got != "ell" {
		t.Fatal(got)
	}
}

func TestImageLayerBoundaries(t *testing.T) {
	cache, modules := fixtures(t)
	m := modules[0]
	for _, size := range []int{511, 512, 513, 65537} {
		source := bytes.Repeat([]byte{0x7e}, size)
		if err := os.WriteFile(cache+m[2].path, source, 0600); err != nil {
			t.Fatal(err)
		}
		m[2].bytes = int64(size)
		m[2].digest = sha256.Sum256(source)
		f, _, err := makeImage(cache, m, 0)
		if err != nil {
			t.Fatal(err)
		}
		// Build the original layer independently so the publisher and client
		// cannot silently agree on a changed digest.
		var archive bytes.Buffer
		w := tar.NewWriter(&archive)
		if err := w.WriteHeader(&tar.Header{Name: "module.zip", Size: int64(size), Mode: 0644, Format: tar.FormatUSTAR}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(source); err != nil {
			t.Fatal(err)
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
		if !matches(archive.Bytes(), f.layer) {
			t.Fatalf("layer changed for size %d", size)
		}
	}
	for _, n := range []int64{m[2].bytes - 1, m[2].bytes, m[2].bytes + 1} {
		bad := m
		bad[2].bytes = n
		if n == m[2].bytes {
			bad[2].digest[0] ^= 1
		}
		if _, _, err := makeImage(cache, bad, 0); err == nil {
			t.Fatalf("accepted source mismatch, expected size %d", n)
		}
	}
}

type borrowedBlobSink struct {
	block []byte
	bytes.Buffer
}

func (s *borrowedBlobSink) WriteImmutable(p []byte) (int, error) {
	s.block = p
	return len(p), nil
}

type regularBlobSink struct {
	writes int
	bytes.Buffer
}

func (s *regularBlobSink) Write(p []byte) (int, error) {
	s.writes++
	return s.Buffer.Write(p)
}

func TestPublishedBlobCopyPaths(t *testing.T) {
	data := bytes.Repeat([]byte("entry"), 32769)
	for _, offset := range []int64{0, 128} {
		reader := &seedReader{bytes.NewReader(data)}
		if _, err := reader.Seek(offset, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		var shared borrowedBlobSink
		n, err := io.Copy(&shared, reader)
		if err != nil || n != int64(len(data))-offset || reader.Len() != 0 || shared.Len() != 0 ||
			!bytes.Equal(shared.block, data[offset:]) || cap(shared.block) != len(shared.block) ||
			&shared.block[0] != &data[offset] {
			t.Fatalf("unexpected immutable transfer %d %v", n, err)
		}
		if _, err := reader.Seek(offset, io.SeekStart); err != nil {
			t.Fatal(err)
		}
		var normal regularBlobSink
		got, err := io.Copy(&normal, reader)
		if err != nil || got != n || normal.writes != 1 || !bytes.Equal(normal.Bytes(), data[offset:]) {
			t.Fatalf("ordinary transfer changed %d %v", got, err)
		}
	}
}

func TestRegistryMonolithicLayer(t *testing.T) {
	cache, modules := fixtures(t)
	seed := &seedBlobs{blobs: make(map[v1.Hash]seedBlob)}
	f, img, err := prepareImage(cache, modules[0], 0, seed)
	if err != nil {
		t.Fatal(err)
	}
	data := seed.blobs[f.layer].data
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)), registry.WithBlobHandler(seed))
	var uploads int
	publisher := localRegistry{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Query().Get("digest") != f.layer.String() ||
			r.ContentLength != int64(len(data)) || r.Header.Get("Content-Type") != "application/octet-stream" {
			t.Fatal("unexpected layer request", r.Method, r.URL, r.ContentLength)
		}
		uploads++
		reg.ServeHTTP(w, r)
	})}
	// Inject corruption into the staged layer before publication. Even
	// a same-size replacement must fail verification in the registry.
	data[0] ^= 1
	if err := publisher.publishLayer(f, img); err == nil {
		t.Fatal("corrupt layer accepted")
	}
	if _, err := seed.lookup(f.layer); err != registry.ErrNotFound {
		t.Fatal("failed upload became visible", err)
	}
	data[0] ^= 1
	if err := publisher.publishLayer(f, img); err != nil {
		t.Fatal(err)
	}
	got, err := seed.lookup(f.layer)
	if err != nil || !matches(got, f.layer) || uploads != 2 {
		t.Fatal("unexpected layer publication", uploads, err)
	}
	mismatch := localRegistry{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Docker-Content-Digest", f.config.String())
		w.WriteHeader(http.StatusCreated)
	})}
	if err := mismatch.publishLayer(f, img); err == nil {
		t.Fatal("accepted mismatched digest in upload response")
	}
}
