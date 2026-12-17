package server

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/client"
)

func routeTestServer(t testing.TB) *Server {
	t.Helper()
	s, err := New(Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{}})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addTestPeer(s *Server, primary string, aliases ...string) *peerState {
	p := &peerState{server: s, primary: primary}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.active[primary] = peerConn{peerState: p}
	p.addAliasLocked(primary)
	for _, alias := range aliases {
		p.addAliasLocked(alias)
	}
	return p
}

func TestRouteRetirementAndResetSharing(t *testing.T) {
	s := routeTestServer(t)
	a := addTestPeer(s, "server-a", "initial-a", "preferred-a")
	b := addTestPeer(s, "server-b", "initial-b")
	token := []byte("shared-peer-key!")
	index := s.resetIndex(token)
	a.indexPeerToken(token, true)
	a.indexPeerToken(token, true)
	b.indexPeerToken(token, true)
	if len(s.resetRoutes[index].shared) != 2 || len(a.resetKeys) != 1 {
		t.Fatal("expected one reset index per connection")
	}
	c := addTestPeer(s, "server-c")
	c.indexPeerToken(token, true)
	if len(s.resetRoutes[index].shared) != 3 {
		t.Fatal("third owner of shared reset index was lost")
	}
	s.removeConnection(c)
	a.indexPeerToken(token, false)
	if len(a.resetKeys) != 0 || s.resetRoutes[index].single != b {
		t.Fatal("reset retirement left stale state or deleted a shared route")
	}
	a.indexPeerToken(token, true)
	for range 64 {
		cid, err := a.generateConnectionID()
		if err != nil {
			t.Fatal(err)
		}
		a.onLocalCID(cid, true)
		if s.routes[string(cid)] != a.primary || len(a.aliases) != 4 {
			t.Fatal("rotating CID was not reserved exactly once")
		}
		a.onLocalCID(cid, false)
		if _, ok := s.routes[string(cid)]; ok || len(a.aliases) != 3 {
			t.Fatal("retired CID retained in routing state")
		}
	}
	// Retiring the original server CID leaves the stable key intact.
	a.onLocalCID([]byte(a.primary), false)
	if _, ok := s.routes[a.primary]; ok || s.active[a.primary].peerState != a {
		t.Fatal("retiring a CID removed the active connection or kept its alias")
	}
	// A stale reverse entry must never cause removal of a reassigned alias.
	s.mu.Lock()
	b.addAliasLocked("preferred-a")
	s.mu.Unlock()
	s.removeConnection(a)
	if len(s.active) != 1 || s.routes["preferred-a"] != b.primary || len(s.routes) != 3 || s.resetRoutes[index].single != b {
		t.Fatal("cleanup left stale state or affected another peer")
	}
	s.removeConnection(b)
	if len(s.active)+len(s.routes)+len(s.resetRoutes) != 0 {
		t.Fatal("route tables are not empty")
	}
}

func TestRouteCallbacksAfterKeyReuse(t *testing.T) {
	s := routeTestServer(t)
	p := addTestPeer(s, "server-a", "initial-a")
	s.removeConnection(p)
	next := addTestPeer(s, p.primary, "initial-a")
	token := []byte("shared-peer-key!")
	next.indexPeerToken(token, true)
	p.onLocalCID([]byte("initial-a"), false)
	p.indexPeerToken(token, false)
	p.indexPeerToken([]byte("late-peer-token!"), true)
	if _, err := p.generateConnectionID(); !errors.Is(err, net.ErrClosed) {
		t.Fatalf("stale CID generator returned %v", err)
	}
	s.removeConnection(p)
	if s.active[p.primary].peerState != next || s.routes["initial-a"] != p.primary || len(s.resetRoutes) != 1 || s.resetRoutes[s.resetIndex(token)].single != next {
		t.Fatal("stale callbacks modified replacement connection")
	}
}

func TestRouteConcurrentRemoval(t *testing.T) {
	s := routeTestServer(t)
	p := addTestPeer(s, "server-a", "initial-a")
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 8 {
		wg.Go(func() {
			<-start
			token := [16]byte{byte(i)}
			for range 32 {
				p.indexPeerToken(token[:], true)
				cid, err := p.generateConnectionID()
				if errors.Is(err, net.ErrClosed) {
					break
				}
				if err != nil {
					t.Error(err)
					return
				}
				p.indexPeerToken(token[:], false)
				p.onLocalCID(cid, false)
			}
			s.removeConnection(p)
		})
	}
	close(start)
	wg.Wait()
	if len(s.active)+len(s.routes)+len(s.resetRoutes) != 0 || p.aliases != nil || p.resetKeys != nil {
		t.Fatal("concurrent removal leaked routes")
	}
}

func TestRouteCleanupAfterMigration(t *testing.T) {
	fixture := httptest.NewTLSServer(nil)
	fixture.Close()
	s, err := New(Config{
		Addr: "127.0.0.1:0", PreferredIPv4: "127.0.0.1:0",
		TLSConfig: &tls.Config{Certificates: fixture.TLS.Certificates},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(); err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	c, err := client.New(client.Config{
		RemoteAddr: s.Addr().String(),
		TLSConfig:  &tls.Config{InsecureSkipVerify: true}, // test fixture
	})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	conn, err := s.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	var p *peerState
	for _, peer := range s.active {
		if peer.conn == conn {
			p = peer.peerState
		}
	}
	s.mu.Unlock()
	if p == nil {
		t.Fatal("connection has no route owner")
	}
	if err := c.MigrateToPreferredAddress(ctx); err != nil {
		t.Fatal(err)
	}
	wait := func(condition func() bool) {
		t.Helper()
		for {
			s.mu.Lock()
			ok := condition()
			s.mu.Unlock()
			if ok {
				return
			}
			select {
			case <-ctx.Done():
				t.Fatal(ctx.Err())
			case <-time.After(time.Millisecond):
			}
		}
	}
	wait(func() bool {
		peer := s.active[p.primary]
		return peer.peerState == p && peer.udp == s.preferred4 && len(p.aliases) > 1
	})
	conn.Close(net.ErrClosed)
	wait(func() bool {
		return len(s.active)+len(s.routes)+len(s.resetRoutes) == 0 && p.aliases == nil && p.resetKeys == nil
	})
}
