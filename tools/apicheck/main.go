// Command apicheck compares the importable Go packages at two local commits.
// From the repository root, run go -C tools/apicheck run . BASE HEAD.
// Fetch both refs first. The comparison uses the current GOOS, GOARCH and
// build tags, ignores tests, and never checks out files in the working tree.
package main

import (
	"archive/zip"
	"fmt"
	"go/types"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/exp/apidiff"
	"golang.org/x/tools/go/packages"
)

func main() {
	if len(os.Args) != 3 {
		fmt.Fprintln(os.Stderr, "usage: apicheck BASE HEAD")
		os.Exit(2)
	}
	base, head := mustRead(os.Args[1]), mustRead(os.Args[2])
	failures := compare(base, head)
	for _, problem := range failures {
		fmt.Fprintln(os.Stderr, problem)
	}
	fmt.Printf("Public Go API: %d baseline packages, %d candidate packages, %d incompatible changes\n",
		len(base.pkgs), len(head.pkgs), len(failures))
	if len(failures) != 0 {
		os.Exit(1)
	}
}

func mustRead(ref string) *api {
	a, err := readRef(ref)
	if err != nil {
		fmt.Fprintf(os.Stderr, "apicheck %q: %v\n", ref, err)
		os.Exit(2)
	}
	return a
}

func readRef(ref string) (*api, error) {
	id, err := exec.Command("git", "rev-parse", "--verify", "--end-of-options", ref+"^{commit}").Output()
	if err != nil {
		return nil, fmt.Errorf("cannot resolve commit (fetch both refs before comparing): %w", err)
	}
	tmp, err := os.MkdirTemp("", "apicheck-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)
	archive := filepath.Join(tmp, "snapshot.zip")
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		return nil, err
	}
	cmd := exec.Command("git", "-C", strings.TrimSpace(string(root)), "archive", "--format=zip", "--output="+archive, strings.TrimSpace(string(id)))
	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("git archive: %w: %s", err, out)
	}
	r, err := zip.OpenReader(archive)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	dir := filepath.Join(tmp, "src")
	if err := os.CopyFS(dir, r); err != nil {
		return nil, err
	}
	return load(dir)
}

type api struct {
	pkgs    map[string]*types.Package
	exposed map[string]*types.Package
}

func excluded(path string) bool {
	for part := range strings.SplitSeq(path, "/") {
		switch part {
		case "internal", "cmd", "test", "tests", "testdata":
			return true
		}
	}
	return false
}

func load(dir string) (*api, error) {
	cfg := &packages.Config{
		Dir:        dir,
		Mode:       packages.LoadTypes | packages.NeedModule,
		Env:        append(os.Environ(), "GOWORK=off", "GOTOOLCHAIN=local"),
		BuildFlags: []string{"-mod=readonly"},
	}
	// ./... follows Go's own build constraints and omits nested modules.
	pkgs, err := packages.Load(cfg, "./...")
	if err != nil {
		return nil, err
	}
	a := &api{pkgs: make(map[string]*types.Package), exposed: make(map[string]*types.Package)}
	var module string
	for _, p := range pkgs {
		if p.Name == "main" || p.Module != nil && excluded(strings.TrimPrefix(p.PkgPath, p.Module.Path)) {
			continue
		}
		if packages.PrintErrors([]*packages.Package{p}) != 0 || p.IllTyped {
			return nil, fmt.Errorf("cannot type-check %s", p.PkgPath)
		}
		if p.Module == nil || !p.Module.Main || len(p.GoFiles) == 0 {
			continue
		}
		module = p.Module.Path
		a.pkgs[p.PkgPath] = p.Types
	}
	if len(a.pkgs) == 0 {
		return nil, fmt.Errorf("no importable packages found in the root module")
	}
	a.includeExposedTypes(module)
	return a, nil
}

func compare(old, new *api) []string {
	var failures []string
	check := func(label string, before, after *types.Package) {
		for _, change := range apidiff.Changes(before, after).Changes {
			if !change.Compatible {
				failures = append(failures, label+": "+change.Message)
			}
		}
	}
	for _, path := range slices.Sorted(maps.Keys(old.pkgs)) {
		before, after := old.pkgs[path], new.pkgs[path]
		if after == nil {
			failures = append(failures, path+": removed")
			continue
		}
		if before.Name() != after.Name() {
			failures = append(failures, fmt.Sprintf("%s: package renamed from %s to %s", path, before.Name(), after.Name()))
		}
		check(path, before, after)
	}
	// Internal package names and existence aren't API. A removed public
	// reference to one is reported by the public package comparison above.
	for _, path := range slices.Sorted(maps.Keys(old.exposed)) {
		if after := new.exposed[path]; after != nil {
			check("exposed type from "+path, old.exposed[path], after)
		}
	}
	return failures
}
