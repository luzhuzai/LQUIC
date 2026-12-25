package http3

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"

	"github.com/luzhuzai/LQUIC/internal/transport"
)

func TestLocalAddrContextSnapshot(t *testing.T) {
	var peer peerControlState
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), earlyDataContextKey{}, true))
	defer cancel()
	first := transport.Path{Remote: netip.MustParseAddrPort("192.0.2.1:80"), Local: netip.MustParseAddrPort("192.0.2.2:443")}
	second := transport.Path{Remote: netip.MustParseAddrPort("[2001:db8::1]:8080"), Local: netip.MustParseAddrPort("[fe80::2%test]:443")}
	req := new(http.Request)
	a := peer.pathContext(ctx, req, first)
	if req.RemoteAddr != first.Remote.String() {
		t.Fatal(req.RemoteAddr)
	}
	other := peer.pathContext(ctx, req, first)
	b := peer.pathContext(ctx, req, second)
	if req.RemoteAddr != second.Remote.String() {
		t.Fatal(req.RemoteAddr)
	}
	local := func(c context.Context) *net.UDPAddr { return c.Value(http.LocalAddrContextKey).(*net.UDPAddr) }
	if local(a).AddrPort() != first.Local || local(b).AddrPort() != second.Local {
		t.Fatal("path metadata changed during migration")
	}
	local(a).IP[0] = 0
	if local(a) == local(other) || local(other).AddrPort() != first.Local {
		t.Fatal("two requests share mutable address data")
	}
	if _, ok := peer.pathContext(ctx, req, transport.Path{}).Value(http.LocalAddrContextKey).(*net.UDPAddr); ok {
		t.Fatal("fabricated address")
	}
	if b.Value(earlyDataContextKey{}) != true {
		t.Fatal("lost parent key")
	}
	cancel()
	if b.Err() != context.Canceled || b.Done() != ctx.Done() {
		t.Fatal("lost parent cancellation")
	}
}

func TestConcurrentPathMetadata(t *testing.T) {
	var peer peerControlState
	path := transport.Path{Remote: netip.MustParseAddrPort("[::1]:1234"), Local: netip.MustParseAddrPort("127.0.0.1:443")}
	c := peer.pathContext(t.Context(), new(http.Request), path)
	const readers = 16
	var wg sync.WaitGroup
	var locals [readers]*net.UDPAddr
	for i := range readers {
		wg.Go(func() {
			locals[i] = c.Value(http.LocalAddrContextKey).(*net.UDPAddr)
			current := path
			current.Remote = netip.AddrPortFrom(path.Remote.Addr(), uint16(1000+i))
			req := new(http.Request)
			peer.pathContext(t.Context(), req, current)
			if req.RemoteAddr != current.Remote.String() {
				t.Errorf("wrong path %s", req.RemoteAddr)
			}
		})
	}
	wg.Wait()
	for _, a := range locals {
		if a == nil || a != locals[0] || a.AddrPort() != path.Local {
			t.Fatal("inconsistent local address within a request")
		}
	}
}

func BenchmarkRequestPathContext(b *testing.B) {
	path := transport.Path{Remote: netip.MustParseAddrPort("192.0.2.1:23456"), Local: netip.MustParseAddrPort("192.0.2.2:443")}
	for _, read := range []bool{false, true} {
		name := "no-lookup"
		if read {
			name = "lookup"
		}
		b.Run(name, func(b *testing.B) {
			var peer peerControlState
			var req http.Request
			ctx := context.Background()
			b.ReportAllocs()
			for b.Loop() {
				c := peer.pathContext(ctx, &req, path)
				if read && c.Value(http.LocalAddrContextKey) == nil {
					b.Fatal("missing local address")
				}
			}
		})
	}
}
