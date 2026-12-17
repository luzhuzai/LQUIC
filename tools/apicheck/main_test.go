package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func fixture(t *testing.T, changes map[string]string) *api {
	t.Helper()
	files := map[string]string{
		"go.mod": "module example.com/lib\n\ngo 1.26.0\n",
		"lib.go": `package lib
import "example.com/lib/internal/transport"
type Conn = transport.Connection
func Open(addr string) *Conn { return nil }
const Version = 1`,
		"lib_test.go":      "package lib\nfunc TestOnly() {}",
		"http3/http.go":    "package http3\ntype Handler interface { Serve() }",
		"client/client.go": "package client\nfunc Dial() {}",
		"internal/transport/conn.go": `package transport
type Connection struct { ID int; private bool }
func (*Connection) Close() {}
func (Connection) Stats() Stats { return Stats{} }
type Stats struct { Bytes int }
func Unrelated() {}`,
		"cmd/ignored/doc.go":    "package ignored\nfunc Exported() {}",
		"examples/tool/main.go": "package main\nfunc main() {}",
		"tests/helper/doc.go":   "package helper\nfunc Exported() {}",
		"benchmarks/go.mod":     "module example.com/other\n\ngo 1.26.0\n",
		"benchmarks/bench.go":   "package bench\nfunc Bench() {}",
	}
	for path, data := range changes {
		files[path] = data
	}
	dir := t.TempDir()
	for path, data := range files {
		if data == "" {
			continue
		}
		file := filepath.Join(dir, path)
		if err := os.MkdirAll(filepath.Dir(file), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(data), 0644); err != nil {
			t.Fatal(err)
		}
	}
	a, err := load(dir)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestCompatibility(t *testing.T) {
	base := fixture(t, nil)
	if len(base.pkgs) != 3 {
		t.Fatalf("expected root, client and http3, got %d imports", len(base.pkgs))
	}
	newAPI := fixture(t, map[string]string{
		"lib.go": `package lib
import "example.com/lib/internal/transport"
type Conn = transport.Connection
func Open(address string) *Conn { return nil }
const Version = 1
func Added() {}`,
		"internal/transport/conn.go": `package transport
type Connection struct { ID int; Tag string }
func (*Connection) Close() {}
func (Connection) Stats() Stats { return Stats{} }
type Stats struct { Bytes int }`,
		"lib_test.go":         "",
		"newpkg/doc.go":       "package newpkg",
		"cmd/ignored/doc.go":  "",
		"tests/helper/doc.go": "",
		"benchmarks/bench.go": "",
	})
	if got := compare(base, newAPI); len(got) != 0 {
		t.Fatalf("compatible changes rejected: %v", got)
	}
}

func TestBreaks(t *testing.T) {
	base := fixture(t, nil)
	next := fixture(t, map[string]string{
		"lib.go": `package lib
import "example.com/lib/internal/transport"
type Conn = transport.Connection
func Open(address int) *Conn { return nil }
const Version = 2`,
		"internal/transport/conn.go": `package transport
type Connection struct { ID string }
func (*Connection) Stats() Stats { return Stats{} }
type Stats struct { Bytes string }`,
		"http3/http.go":    "package http3\ntype Handler interface { Serve(); Close() }",
		"client/client.go": "",
	})
	got := strings.Join(compare(base, next), "\n")
	for _, want := range []string{"lib/client: removed", "lib/http3: Handler.Close", "Open:", "Version:", "Connection.ID", "Connection).Close", "Connection.Stats", "Stats.Bytes"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in\n%s", want, got)
		}
	}
}

func TestPackageNameAndModulePath(t *testing.T) {
	base := fixture(t, nil)
	renamed := fixture(t, map[string]string{"client/client.go": "package clients\nfunc Dial() {}"})
	if got := compare(base, renamed); len(got) != 1 || !strings.Contains(got[0], "package renamed") {
		t.Fatalf("renamed package: %v", got)
	}
	moved := fixture(t, map[string]string{
		"go.mod": "module example.com/v2lib\n\ngo 1.26.0\n",
		"lib.go": "package lib",
	})
	if got := strings.Join(compare(base, moved), "\n"); !strings.Contains(got, "example.com/lib: removed") {
		t.Fatalf("missing module path change: %s", got)
	}
}

func TestInvalidSnapshotFailsClosed(t *testing.T) {
	dir := t.TempDir()
	for name, content := range map[string]string{
		"go.mod":    "module example.com/broken\n\ngo 1.26.0\n",
		"broken.go": "package broken\nvar Public = missing",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if a, err := load(dir); err == nil {
		t.Fatalf("accepted ill-typed API: %v", a)
	}
}

func TestExposedInterfaceMethodSet(t *testing.T) {
	create := func(methods string) *api {
		return fixture(t, map[string]string{
			"internal/transport/conn.go": "package transport\ntype Connection interface { " + methods + " }",
		})
	}
	before := create("Close()")
	after := create("Close(); Read()")
	for _, pair := range [][2]*api{{before, after}, {after, before}} {
		if got := strings.Join(compare(pair[0], pair[1]), "\n"); !strings.Contains(got, "Read") {
			t.Fatalf("missing interface change: %s", got)
		}
	}
}
