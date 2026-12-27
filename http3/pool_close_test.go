package http3

import (
	"crypto/tls"
	"net"
	"testing"
	"testing/synctest"

	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/internal/transport"
)

// Pause explicit eviction between publishing Done and closing the socket.
// The dialer must still abort exchanges but must not steal the UDP flush.
func TestPoolExplicitCloseOwnsEndpoint(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		conn, err := transport.NewConnection(transport.ConnConfig{
			Role: transport.Client, PeerConnID: []byte("server01"), TLSConfig: &tls.Config{ServerName: "localhost"},
		})
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(nil)
		cc := &clientConn{key: "peer", endpoint: &client.Client{}, peer: &peerControlState{conn: conn}, ready: make(chan struct{}), discarded: make(chan struct{})}
		close(cc.ready)
		tr := &Transport{conns: map[*clientConn]struct{}{cc: {}}, pool: map[string]*clientConn{cc.key: cc}}
		resume := make(chan struct{})
		cc.cancel = func() {
			// Trigger the same Done edge as close, before the endpoint flush.
			_ = conn.CloseWithError(errNoError, "")
			<-resume
		}
		closed := make(chan struct{})
		go func() { _ = tr.Close(); close(closed) }()
		<-conn.Done()
		// A cancellation callback can close the transport again. Joining the
		// first close here would deadlock on resume.
		_ = tr.Close()
		if got := tr.finishDial(cc); got != nil {
			t.Error("dialer took the explicitly evicted endpoint")
		}
		select {
		case <-closed:
			t.Error("close returned before flush")
		default:
		}
		close(resume)
		<-closed
	})
}

func TestPoolDialOwnsPeerAndUnpublishedClose(t *testing.T) {
	cc := &clientConn{key: "peer", endpoint: &client.Client{}}
	replacement := &clientConn{key: cc.key}
	tr := &Transport{conns: map[*clientConn]struct{}{cc: {}, replacement: {}}, pool: map[string]*clientConn{cc.key: replacement}}
	if tr.finishDial(cc) != cc.endpoint || tr.finishDial(cc) != nil {
		t.Fatal("peer-initiated close did not claim exactly one endpoint")
	}
	if tr.pool[cc.key] != replacement || len(tr.conns) != 1 {
		t.Fatal("closed replacement connection")
	}
	// Eviction during a pending dial cannot close an unpublished socket.
	pending := &clientConn{ready: make(chan struct{}), discarded: make(chan struct{}), cancel: func() {}}
	pending.close()
	pending.err, pending.endpoint = net.ErrClosed, &client.Client{}
	close(pending.ready)
	if tr.finishDial(pending) != pending.endpoint {
		t.Fatal("abandoned canceled dial")
	}
}
