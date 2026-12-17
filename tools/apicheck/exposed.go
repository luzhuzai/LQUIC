package main

import (
	"go/token"
	"go/types"
	"strings"
)

// apidiff compares imported named types by package path and type name. That
// alone misses method and field changes to types such as lquic.Conn, an alias
// for internal/transport.Connection. Walk exported signatures, methods and
// fields to check just the reachable types from otherwise excluded packages.
func (a *api) includeExposedTypes(module string) {
	seen := make(map[types.Type]bool)
	var walk func(types.Type)
	walk = func(t types.Type) {
		t = types.Unalias(t)
		if seen[t] {
			return
		}
		seen[t] = true
		switch t := t.(type) {
		case *types.Named:
			for arg := range t.TypeArgs().Types() {
				walk(arg)
			}
			p := t.Obj().Pkg()
			if p == nil || p.Path() != module && !strings.HasPrefix(p.Path(), module+"/") {
				return
			}
			if excluded(strings.TrimPrefix(p.Path(), module)) {
				a.expose(t)
			}
			walk(t.Underlying())
			for m := range t.Methods() {
				if m.Exported() {
					walk(m.Type())
				}
			}
		case *types.Signature:
			walk(t.Params())
			walk(t.Results())
		case *types.Tuple:
			for v := range t.Variables() {
				walk(v.Type())
			}
		case *types.Struct:
			for f := range t.Fields() {
				if f.Exported() || f.Embedded() {
					walk(f.Type())
				}
			}
		case *types.Interface:
			for m := range t.Methods() {
				if m.Exported() {
					walk(m.Type())
				}
			}
		case *types.Map:
			walk(t.Key())
			walk(t.Elem())
		case interface{ Elem() types.Type }: // array, slice, pointer or channel
			walk(t.Elem())
		}
	}
	for _, pkg := range a.pkgs {
		for _, name := range pkg.Scope().Names() {
			if token.IsExported(name) {
				walk(pkg.Scope().Lookup(name).Type())
			}
		}
	}
}

// Rebind each exposed type and its receivers to a package that contains no
// unrelated internal declarations. Leave signature references unchanged so
// the usual import path and type name comparisons still apply.
func (a *api) expose(t *types.Named) {
	p := t.Obj().Pkg()
	view := a.exposed[p.Path()]
	if view == nil {
		view = types.NewPackage(p.Path(), p.Name())
		a.exposed[p.Path()] = view
	}
	name := types.TypeString(t, types.RelativeTo(p))
	if !t.Obj().Exported() {
		name = "Exposed_" + name
	}
	obj := types.NewTypeName(token.NoPos, view, name, nil)
	named := types.NewNamed(obj, nil, nil)
	if view.Scope().Insert(obj) != nil {
		return
	}
	rebind := func(m *types.Func) *types.Func {
		sig := m.Signature()
		var receiver types.Type = named
		if _, pointer := sig.Recv().Type().(*types.Pointer); pointer {
			receiver = types.NewPointer(named)
		}
		recv := types.NewVar(token.NoPos, view, "", receiver)
		method := types.NewSignatureType(recv, nil, nil, sig.Params(), sig.Results(), sig.Variadic())
		return types.NewFunc(token.NoPos, view, m.Name(), method)
	}
	if iface, ok := t.Underlying().(*types.Interface); ok {
		// Interface methods live on the underlying interface. Preserve
		// private methods too, as they restrict external implementations.
		var methods []*types.Func
		for m := range iface.Methods() {
			methods = append(methods, rebind(m))
		}
		named.SetUnderlying(types.NewInterfaceType(methods, nil).Complete())
		return
	}
	named.SetUnderlying(t.Underlying())
	for m := range t.Methods() {
		if m.Exported() {
			named.AddMethod(rebind(m))
		}
	}
}
