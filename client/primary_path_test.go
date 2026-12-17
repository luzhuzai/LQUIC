package client_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/multipath"
	"github.com/luzhuzai/LQUIC/server"
)

// Close path zero after using both packet-number spaces. Its successor
// needs to drive timers, stream control frames and key updates on its own.
func TestMultipathAbandonPrimary(t *testing.T) {
	cfg := &lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 2}, EnableDatagrams: true, InitialMaxData: 4096, InitialMaxStreamDataBidiRemote: 2048}
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}}, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	a, _ := cl.Conn()
	b, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = a.ClosePath(0, 0); !errors.Is(err, multipath.ErrNoPath) {
		t.Fatalf("abandoned only path: %v", err)
	}
	id, err := cl.AddPath(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	wait := func(pred func() bool) {
		t.Helper()
		for !pred() {
			select {
			case <-ctx.Done():
				t.Fatalf("timeout: %v %v %+v %+v", a.Err(), b.Err(), a.Paths(), b.Paths())
			case <-time.After(3 * time.Millisecond):
			}
		}
	}
	wait(func() bool { return len(b.Paths()) > 1 && b.Paths()[1].State == multipath.PathValidated })
	old := a.ActivePath()
	if err = a.ClosePath(0, 0); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return b.Paths()[0].State == multipath.PathAbandoned })
	if a.ActivePath() == old || a.ActivePath().Local != b.ActivePath().Remote {
		t.Fatal("wrong alternate tuple")
	}
	if err = b.ClosePath(id, 0); !errors.Is(err, multipath.ErrNoPath) {
		t.Fatalf("abandoned only remaining path: %v", err)
	}
	if err = cl.MigratePath(ctx, 0, nil); !errors.Is(err, multipath.ErrNoPath) {
		t.Fatal("reused retired path", err)
	}
	before := a.ActivePath()
	if err = cl.Migrate(ctx, nil); err != nil {
		t.Fatal("migrate surviving route:", err)
	}
	if a.ActivePath() == before {
		t.Fatal("migration did not change survivor socket")
	}
	wait(func() bool { return a.ActivePath().Local == b.ActivePath().Remote })
	wait(func() bool { return a.InitiateKeyUpdate() == nil })
	tx, err := a.OpenStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	data := bytes.Repeat([]byte("remaining"), 3000)
	done := make(chan error, 2)
	go func() {
		_, e := tx.Write(data)
		if e == nil {
			e = tx.Close()
		}
		done <- e
	}()
	rx, err := b.AcceptStream(ctx)
	if err != nil {
		t.Fatalf("accept: %v %v %v", err, a.Err(), b.Err())
	}
	go func() {
		body, e := io.ReadAll(rx)
		if e == nil && !bytes.Equal(data, body) {
			e = errors.New("corrupt stream after path change")
		}
		if e == nil {
			e = rx.Close()
		}
		done <- e
	}()
	for range 2 {
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatalf("timeout: %v %v %+v %+v", a.Err(), b.Err(), a.Paths(), b.Paths())
		}
	}
	if err = b.SendDatagram([]byte("confirmed")); err != nil {
		t.Fatal(err)
	}
	if d, e := a.ReceiveDatagram(ctx); e != nil || string(d) != "confirmed" {
		t.Fatalf("reply %q %v", d, e)
	}
	if err = a.CloseWithError(42, "done"); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return b.State() >= lquic.StateDraining })
}
