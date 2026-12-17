package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"testing/synctest"

	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func TestDatagramQueueDisabled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c, err := NewConnection(ConnConfig{
			TLSConfig: &tls.Config{ServerName: "localhost"}, PeerConnID: []byte("initial0"),
		})
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(nil)
		// Peer support alone cannot enable our receiver.
		c.peerTP.MaxDatagramFrameSize, c.hasPeerTP = 1200, true
		if c.datagrams != nil || c.DatagramsEnabled() {
			t.Fatal("stream-only connection allocated a DATAGRAM queue")
		}
		for _, level := range []tlsquic.EncryptionLevel{tlsquic.LevelEarly, tlsquic.LevelApplication} {
			if err := c.handleFrameLocked(level, 2, wire.DatagramFrame{Data: []byte{1}}); err == nil {
				t.Fatal("accepted a DATAGRAM without advertising support")
			}
		}
		if c.Stats().DatagramsDropped != 0 {
			t.Fatal("unsupported frame counted as a queue overflow")
		}

		// A disabled receive still waits until cancellation or closure.
		result := make(chan error, 1)
		wait := func(ctx context.Context) {
			go func() {
				_, err := c.ReceiveDatagram(ctx)
				result <- err
			}()
			synctest.Wait()
			select {
			case err := <-result:
				t.Fatalf("receive returned early: %v", err)
			default:
			}
		}
		ctx, cancel := context.WithCancel(t.Context())
		wait(ctx)
		cancel()
		if err := <-result; !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
		wait(t.Context())
		closed := errors.New("closed by test")
		c.Close(closed)
		if err := <-result; !errors.Is(err, closed) {
			t.Fatal(err)
		}
	})
}

func TestDatagramQueueBeforeHandshake(t *testing.T) {
	for _, cfg := range []ConnConfig{
		{EnableDatagrams: true},
		{TransportParameters: TransportParameters{MaxDatagramFrameSize: 1200}},
	} {
		cfg.Role, cfg.Enable0RTT = Server, true
		cfg.TLSConfig = &tls.Config{NextProtos: []string{"test"}}
		cfg.InitialDestinationCID = []byte("initial0")
		c, err := NewConnection(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close(nil)
		if cap(c.datagrams) != 64 || c.DatagramsEnabled() {
			t.Fatal("receive queue must be ready before peer parameters arrive")
		}
		if err := c.handleFrameLocked(tlsquic.LevelEarly, 2, wire.DatagramFrame{Data: []byte{1}}); err != nil {
			t.Fatal(err)
		}
		if err := c.switchVersionLocked(wire.Version2); err != nil {
			t.Fatal(err)
		}
		c.peerTP.MaxDatagramFrameSize, c.hasPeerTP = 1200, true
		if !c.DatagramsEnabled() {
			t.Fatal("missing DATAGRAM negotiation")
		}
		if err := c.handleFrameLocked(tlsquic.LevelApplication, 2, wire.DatagramFrame{Data: []byte{2}}); err != nil {
			t.Fatal(err)
		}
		if len(c.datagrams) != 2 {
			t.Fatal("lost 0-RTT or application DATAGRAM")
		}
		for _, expected := range []byte{1, 2} {
			if got, err := c.ReceiveDatagram(t.Context()); err != nil || len(got) != 1 || got[0] != expected {
				t.Fatalf("datagram = %v, %v, want [%d]", got, err, expected)
			}
		}
	}
}
