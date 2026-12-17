package transport

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/luzhuzai/LQUIC/internal/recovery"
	"github.com/luzhuzai/LQUIC/internal/tlsquic"
	"github.com/luzhuzai/LQUIC/internal/wire"
)

func keepAliveConnection(t *testing.T) *Connection {
	t.Helper()
	c := resetConnection()
	c.closed = make(chan struct{})
	c.cfg.MaxDatagramSize = 1200
	c.state, c.handshakeConfirmed, c.addressValidated = StateEstablished, true, true
	c.recovery.SetHandshakeConfirmed()
	c.keysWrite[tlsquic.LevelApplication] = testKey(t, 1)
	c.lastPacketReceived = time.Now()
	return c
}

func TestKeepAliveScheduling(t *testing.T) {
	c := keepAliveConnection(t)
	if at := c.NextDeadline(); !at.IsZero() {
		t.Fatalf("default keep-alive enabled: %v", at)
	}
	c.cfg.KeepAlivePeriod = 10 * time.Second
	if at := c.NextDeadline(); !at.Equal(c.lastPacketReceived.Add(10 * time.Second)) {
		t.Fatalf("no idle limit: %v", at)
	}
	c.cfg.TransportParameters.MaxIdleTimeout = 8000
	c.peerTP.MaxIdleTimeout = 2000
	if at := c.NextDeadline(); !at.Equal(c.lastPacketReceived.Add(time.Second)) {
		t.Fatalf("did not cap keep-alive at half the peer limit: %v", at)
	}
	c.handshakeConfirmed = false
	if !c.keepAliveDeadlineLocked().IsZero() {
		t.Fatal("keep-alive before handshake confirmation")
	}
	c.handshakeConfirmed = true
	c.queueAppLocked(wire.PingFrame{})
	if !c.keepAliveDeadlineLocked().IsZero() {
		t.Fatal("keep-alive despite pending data")
	}
}

func TestKeepAliveUnansweredProbeExpires(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		c := keepAliveConnection(t)
		c.cfg.KeepAlivePeriod = 100 * time.Millisecond
		c.cfg.TransportParameters.MaxIdleTimeout = 5000
		time.Sleep(c.cfg.KeepAlivePeriod)
		if err := c.RunDue(time.Now()); err != nil {
			t.Fatal(err)
		}
		if len(c.DrainDatagrams()) != 1 || c.Stats().KeepAliveProbes != 1 || c.firstSendAfterReceive.IsZero() {
			t.Fatal("missing ack-eliciting keep-alive")
		}
		first := c.firstSendAfterReceive
		if !c.keepAliveDeadlineLocked().IsZero() {
			t.Fatal("scheduled another keep-alive without receiving a packet")
		}
		// Let the peer disappear. Fire every actual loss alarm until the
		// idle deadline, including consecutive backoffs and probe sends.
		expiry := first.Add(5 * time.Second)
		for i := 0; i < 20 && c.State() != StateClosed; i++ {
			next := c.NextDeadline()
			if next.After(expiry) || next.IsZero() {
				t.Fatalf("idle deadline moved: next %v, want at most %v", next, expiry)
			}
			time.Sleep(time.Until(next))
			if err := c.RunDue(time.Now()); err != nil {
				t.Fatal(err)
			}
			c.DrainDatagrams()
		}
		if !errors.Is(c.Err(), ErrIdleTimeout) || !time.Now().Equal(expiry) {
			t.Fatalf("connection expired at %v with %v, want idle timeout at %v", time.Now(), c.Err(), expiry)
		}
		if c.stats.KeepAliveProbes != 1 || c.recovery.PTOCount() < 2 || c.firstSendAfterReceive != first {
			t.Fatalf("keep-alives=%d, PTO backoffs=%d, first send=%v", c.stats.KeepAliveProbes, c.recovery.PTOCount(), c.firstSendAfterReceive)
		}
	})
}

func TestKeepAliveIdleFloor(t *testing.T) {
	c := keepAliveConnection(t)
	c.cfg.TransportParameters.MaxIdleTimeout = 5
	base := c.recovery.BasePTO(recovery.Application, -1)
	for range 20 {
		c.recovery.OnPTO(recovery.Application)
	}
	if c.recovery.PTO(recovery.Application, -1) <= base {
		t.Fatal("PTO should back off")
	}
	if got := c.NextDeadline(); !got.Equal(c.lastPacketReceived.Add(3 * base)) {
		t.Fatalf("idle timer must use three base PTOs, got %v", got)
	}
}

func TestHandshakeTimeoutTimerAndInput(t *testing.T) {
	for _, input := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			const timeout = 125 * time.Millisecond
			c, err := NewConnection(ConnConfig{
				TLSConfig:  &tls.Config{ServerName: "localhost", NextProtos: []string{"lquic"}},
				PeerConnID: []byte("initial0"), HandshakeTimeout: timeout,
				TransportParameters: TransportParameters{MaxIdleTimeout: 5000},
			})
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			if err = c.Start(t.Context()); err != nil {
				t.Fatal(err)
			}
			if got := c.NextDeadline(); !got.Equal(started.Add(timeout)) {
				t.Fatal(got)
			}
			time.Sleep(timeout - time.Millisecond)
			c.lastPacketReceived = time.Now()
			if got := c.NextDeadline(); got != c.handshakeDeadline {
				t.Fatal("handshake timeout restarted on receipt")
			}
			time.Sleep(time.Millisecond)
			if input {
				err = c.HandleDatagram([]byte{0})
			} else {
				err = c.RunDue(time.Now())
			}
			if err != nil || c.State() != StateClosed || !errors.Is(c.Err(), ErrHandshakeTimeout) || !errors.Is(c.Err(), context.DeadlineExceeded) {
				t.Fatalf("expiry: %v, state %v, cause %v", err, c.State(), c.Err())
			}
			select {
			case <-c.HandshakeDone():
			default:
				t.Fatal("handshake waiters not notified")
			}
		})
	}
}

func TestTimeoutConfigValidation(t *testing.T) {
	for _, d := range []time.Duration{-time.Second, time.Microsecond} {
		for _, q := range []ConnConfig{{HandshakeTimeout: d}, {KeepAlivePeriod: d}} {
			q.TLSConfig = &tls.Config{ServerName: "localhost", NextProtos: []string{"lquic"}}
			q.PeerConnID = []byte("initial0")
			if _, err := NewConnection(q); err == nil {
				t.Fatal("accepted invalid timeouts", q.HandshakeTimeout, q.KeepAlivePeriod)
			}
		}
	}
}
