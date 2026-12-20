package main

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/google/go-containerregistry/pkg/name"
	"github.com/google/go-containerregistry/pkg/registry"
	v1 "github.com/google/go-containerregistry/pkg/v1"
	"github.com/google/go-containerregistry/pkg/v1/empty"
	"github.com/google/go-containerregistry/pkg/v1/mutate"
	"github.com/google/go-containerregistry/pkg/v1/remote"
	"github.com/google/go-containerregistry/pkg/v1/static"
	"github.com/google/go-containerregistry/pkg/v1/types"
)

const registryName = "canary.lquic.test"

type fixture struct {
	ref                     name.Tag
	manifest, config, layer v1.Hash
	size                    int64
}

// Build one deterministic OCI image per pinned ZIP. Neither startup nor
// replay requires a public registry. The client retains only metadata.
func makeImage(cache string, m module, index int) (fixture, v1.Image, error) {
	var f fixture
	zip, err := os.ReadFile(cache + m[2].path)
	if err != nil {
		return f, nil, err
	}
	if int64(len(zip)) != m[2].bytes || sha256.Sum256(zip) != m[2].digest {
		return f, nil, errors.New("changed image source")
	}
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	if err := w.WriteHeader(&tar.Header{Name: "module.zip", Size: int64(len(zip)), Mode: 0644, Format: tar.FormatUSTAR}); err != nil {
		return f, nil, err
	}
	if _, err := w.Write(zip); err != nil {
		return f, nil, err
	}
	if err := w.Close(); err != nil {
		return f, nil, err
	}
	layer := static.NewLayer(buf.Bytes(), types.OCIUncompressedLayer)
	img, err := mutate.AppendLayers(empty.Image, layer)
	if err != nil {
		return f, nil, err
	}
	cfg, err := img.ConfigFile()
	if err != nil {
		return f, nil, err
	}
	cfg.Architecture, cfg.OS = "amd64", "linux"
	img, err = mutate.ConfigFile(img, cfg)
	if err != nil {
		return f, nil, err
	}
	img = mutate.MediaType(mutate.ConfigMediaType(img, types.OCIConfigJSON), types.OCIManifestSchema1)
	f.ref, err = name.NewTag(registryName+"/lquic/modules:v"+strconv.Itoa(index), name.StrictValidation)
	if err != nil {
		return f, nil, err
	}
	raw, err := img.RawManifest()
	if err != nil {
		return f, nil, err
	}
	manifest, err := img.Manifest()
	if err != nil {
		return f, nil, err
	}
	f.manifest, _, err = v1.SHA256(bytes.NewReader(raw))
	f.config, f.layer = manifest.Config.Digest, manifest.Layers[0].Digest
	f.size = int64(len(raw)) + manifest.Config.Size + manifest.Layers[0].Size
	return f, img, err
}

type localRegistry struct{ http.Handler }

// Seed the registry through its HTTP API before exposing the read-only
// handler. Ignore any host outside this in-process fixture.
func (s localRegistry) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.URL.Host != registryName {
		return nil, errors.New("unexpected seed destination")
	}
	if r.Body != nil {
		defer r.Body.Close()
	}
	r = r.Clone(r.Context())
	if r.Body == nil {
		r.Body = http.NoBody
	}
	dst := httptest.NewRecorder()
	s.ServeHTTP(dst, r)
	resp := dst.Result()
	resp.Request = r
	return resp, nil
}

func buildRegistry(cache string, modules []module) (http.Handler, error) {
	reg := registry.New(registry.Logger(log.New(io.Discard, "", 0)))
	allow := map[string]bool{"/v2/": true}
	for i, m := range modules {
		f, img, err := makeImage(cache, m, i)
		if err != nil {
			return nil, err
		}
		if err := remote.Write(f.ref, img, remote.WithTransport(localRegistry{reg})); err != nil {
			return nil, err
		}
		p := "/v2/" + f.ref.Context().RepositoryStr()
		allow[p+"/manifests/"+f.ref.TagStr()] = true
		allow[p+"/blobs/"+f.config.String()] = true
		allow[p+"/blobs/"+f.layer.String()] = true
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.ProtoMajor != 3 || r.TLS == nil || r.TLS.NegotiatedProtocol != "h3" || !allow[r.URL.Path] || r.URL.RawQuery != "" {
			http.NotFound(w, r)
			return
		}
		reg.ServeHTTP(w, r)
	}), nil
}

// Register the logical endpoint with go-containerregistry while keeping
// dialing, TLS and transport reuse under the existing HTTP/3 client.
type registryRoute struct {
	tr   http.RoundTripper
	addr string
}

func (route registryRoute) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != registryName || req.URL.Scheme != "https" || req.Method != "GET" {
		return nil, errors.New("unexpected registry request")
	}
	r := req.Clone(req.Context())
	r.URL.Host, r.Host = route.addr, route.addr
	resp, err := route.tr.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	if resp.ProtoMajor != 3 || resp.TLS == nil || resp.TLS.NegotiatedProtocol != "h3" || resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("unexpected registry response %s %d", resp.Proto, resp.StatusCode)
	}
	return resp, nil
}

func newPuller(cache string, modules []module) (func(*http.Client, string, int) (int64, error), error) {
	images := make([]fixture, len(modules))
	for i, m := range modules {
		f, _, err := makeImage(cache, m, i)
		if err != nil {
			return nil, err
		}
		images[i] = f
	}
	return func(client *http.Client, origin string, index int) (int64, error) {
		u, err := url.Parse(origin)
		if err != nil || u.Scheme != "https" || !validAddr(u.Host) || index < 0 || index >= len(images) {
			return 0, errors.New("invalid image source")
		}
		ctx, cancel := context.WithTimeout(context.Background(), requestTimeout)
		defer cancel()
		f := images[index]
		img, err := remote.Image(f.ref, remote.WithTransport(registryRoute{client.Transport, u.Host}), remote.WithContext(ctx), remote.WithRetryPredicate(func(error) bool { return false }))
		if err != nil {
			return 0, err
		}
		manifest, err := img.RawManifest()
		if err != nil {
			return 0, err
		}
		if !matches(manifest, f.manifest) {
			return 0, errors.New("image manifest mismatch")
		}
		cfg, err := img.RawConfigFile()
		if err != nil {
			return 0, err
		}
		if !matches(cfg, f.config) {
			return 0, errors.New("image configuration mismatch")
		}
		layer, err := img.LayerByDigest(f.layer)
		if err != nil {
			return 0, err
		}
		body, err := layer.Compressed()
		if err != nil {
			return 0, err
		}
		// LayerByDigest selected the locally pinned digest. The registry
		// reader checks both digest and length at EOF. Read through EOF
		// and propagate its verification error on either transport.
		n, err := io.Copy(io.Discard, body)
		if err = errors.Join(err, body.Close()); err != nil {
			return 0, err
		}
		if int64(len(cfg)+len(manifest))+n != f.size {
			return 0, errors.New("image layer mismatch")
		}
		return f.size, nil
	}, nil
}

func matches(b []byte, want v1.Hash) bool {
	digest, _, err := v1.SHA256(bytes.NewReader(b))
	return err == nil && digest == want
}

// Recompute expected verified bytes on the coordinator from the same
// immutable files. This command does not contact the registry.
func imageSizes(args []string) error {
	f := flag.NewFlagSet("manifest", flag.ContinueOnError)
	cache := f.String("cache", "", "dedicated offline module cache")
	application := f.String("application", "", "go-containerregistry")
	if err := f.Parse(args); err != nil {
		return err
	}
	if f.NArg() != 0 || *cache == "" || *application != imageApp {
		return errors.New("expected image application and cache")
	}
	modules, err := manifest(*cache)
	if err != nil {
		return err
	}
	sizes := make(map[string]int64, len(modules))
	for i, m := range modules {
		img, _, err := makeImage(*cache, m, i)
		if err != nil {
			return err
		}
		sizes[strings.TrimSuffix(m[0].path, ".info")] = img.size
	}
	return json.NewEncoder(os.Stdout).Encode(sizes)
}
