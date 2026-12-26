package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path"
	"strings"

	"github.com/goproxy/goproxy"
)

type artifact struct {
	path   string
	bytes  int64
	digest [sha256.Size]byte
}

// A job fetches all three files for a single pinned module version.
type module [3]artifact

// Read the same immutable cache on each host, hashing once before timing.
// WalkDir sorts names, so the module rotation is repeatable.
func manifest(cache string) ([]module, error) {
	dir := os.DirFS(cache)
	var modules []module
	// WalkDir invokes the callback synchronously. Each hash consumes the
	// bytes before the next file opens, so even a large cache needs only
	// one scratch buffer.
	scratch := make([]byte, 16<<10)
	err := fs.WalkDir(dir, ".", func(file string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return fmt.Errorf("cache contains symlink %q", file)
		}
		if !strings.HasSuffix(file, ".zip") || entry.IsDir() {
			return nil
		}
		if path.Base(path.Dir(file)) != "@v" || strings.HasPrefix(file, "sumdb/") {
			return fmt.Errorf("invalid module cache path %q", file)
		}
		base := strings.TrimSuffix(file, ".zip")
		var m module
		for i, ext := range [...]string{".info", ".mod", ".zip"} {
			a, err := inspect(dir, base+ext, scratch)
			if err != nil {
				return err
			}
			m[i] = a
		}
		modules = append(modules, m)
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(modules) == 0 {
		return nil, errors.New("no pinned modules in cache")
	}
	return modules, nil
}

func inspect(dir fs.FS, file string, scratch []byte) (artifact, error) {
	stat, err := fs.Lstat(dir, file)
	if err != nil {
		return artifact{}, err
	}
	if !stat.Mode().IsRegular() || stat.Size() == 0 {
		return artifact{}, fmt.Errorf("expected nonempty regular file %q", file)
	}
	f, err := dir.Open(file)
	if err != nil {
		return artifact{}, err
	}
	defer f.Close()
	h := sha256.New()
	// Hide os.File.WriteTo, whose generic hash fallback calls io.Copy
	// with a new 32 KiB buffer instead of the supplied storage.
	n, err := io.CopyBuffer(h, struct{ io.Reader }{f}, scratch)
	if err != nil {
		return artifact{}, err
	}
	if n != stat.Size() {
		return artifact{}, fmt.Errorf("size changed for %q", file)
	}
	return artifact{"/" + file, n, [sha256.Size]byte(h.Sum(nil))}, nil
}

func proxy(cache string, modules []module) http.Handler {
	allowed := make(map[string]bool, 3*len(modules))
	for _, m := range modules {
		for _, a := range m {
			allowed[a.path] = true
		}
	}
	g := &goproxy.Goproxy{Cacher: goproxy.DirCacher(cache)}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.ProtoMajor != 3 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h3" || !allowed[r.URL.Path] || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		// Both stacks may use -1 for a GET with no Content-Length.
		// Tell goproxy it is empty only after observing the end of the body.
		if r.ContentLength < 0 {
			var first [1]byte
			if n, err := io.ReadFull(r.Body, first[:]); n != 0 || err != io.EOF {
				http.Error(w, "unexpected request body", http.StatusBadRequest)
				return
			}
			r.ContentLength = 0
		}
		r.Header.Set("Disable-Module-Fetch", "true")
		g.ServeHTTP(w, r)
	})
}
