package client_test

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/multipath"
	"github.com/luzhuzai/LQUIC/server"
)

func TestMultipathMigrateSocket(t *testing.T) {
	cfg := &lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 2}, EnableDatagrams: true}
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}}, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	a, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	b, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = cl.MigratePath(ctx, 1, nil); !errors.Is(err, multipath.ErrNoPath) {
		t.Fatal("migrated unvalidated route", err)
	}
	id, err := cl.AddPath(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	primary := a.ActivePath()
	wait := func(pred func() bool) {
		t.Helper()
		for !pred() {
			select {
			case <-ctx.Done():
				t.Fatalf("waiting for path status: %+v %+v errors: %v %v", a.Paths(), b.Paths(), a.Err(), b.Err())
			case <-time.After(time.Millisecond):
			}
		}
	}
	wait(func() bool { _, ok := b.PathForID(id); return ok })
	// Make all application traffic use the migrating path.
	if err = a.SetPathBackup(0, true); err != nil {
		t.Fatal(err)
	}
	if err = b.SetPathBackup(0, true); err != nil {
		t.Fatal(err)
	}
	wait(func() bool {
		return a.Paths()[0].State == multipath.PathBackup && b.Paths()[0].State == multipath.PathBackup
	})
	for range 2 {
		before, _ := a.PathForID(id)
		if err = cl.MigratePath(ctx, id, nil); err != nil {
			t.Fatalf("migrate: %v, errors: %v %v", err, a.Err(), b.Err())
		}
		after, ok := a.PathForID(id)
		if !ok || before.Local == after.Local || primary != a.ActivePath() || after.Remote != before.Remote {
			t.Fatalf("wrong route change %v -> %v", before, after)
		}
		wait(func() bool { path, ok := b.PathForID(id); return ok && path.Remote == after.Local })
		for _, pair := range [][2]*lquic.Conn{{a, b}, {b, a}} {
			if err = pair[0].SendDatagram([]byte("migrated")); err != nil {
				t.Fatal(err)
			}
			data, e := pair[1].ReceiveDatagram(ctx)
			if e != nil || string(data) != "migrated" {
				t.Fatalf("traffic failed: %q %v", data, e)
			}
		}
	}
}

func TestCloseDuringPathMigration(t *testing.T) {
	cfg := &lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 2}}
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}}, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, QUICConfig: cfg})
	if err != nil {
		t.Fatal(err)
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = srv.Accept(ctx); err != nil {
		t.Fatal(err)
	}
	id, err := cl.AddPath(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}

	// Migration may win validation or observe shutdown. Neither reader
	// may outlive shutdown by blocking on an abandoned input queue.
	start := make(chan struct{})
	done := make(chan struct{}, 3)
	for _, path := range []multipath.PathID{0, id} {
		go func() {
			<-start
			_ = cl.MigratePath(ctx, path, nil)
			done <- struct{}{}
		}()
	}
	go func() {
		<-start
		if err := cl.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			t.Errorf("close: %v", err)
		}
		done <- struct{}{}
	}()
	close(start)
	for range 3 {
		select {
		case <-done:
		case <-ctx.Done():
			t.Fatal("close and migration did not finish")
		}
	}
	select {
	case <-conn.Done():
	case <-ctx.Done():
		t.Fatal("transport still active after close")
	}
	for !cl.InputReleasedForTest() {
		select {
		case <-ctx.Done():
			t.Fatal("migration left queued input or an active reader")
		case <-time.After(time.Millisecond):
		}
	}
}
