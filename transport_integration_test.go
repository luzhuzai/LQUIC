package lquic_test

import (
	"bytes"
	"cmp"
	"context"
	"crypto/tls"
	"io"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/server"
)

func newNativePair(t *testing.T, clientConfig, serverConfig *lquic.QUICConfig) (context.Context, *client.Client, *lquic.Conn, *lquic.Conn) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
	t.Cleanup(cancel)
	srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}}, QUICConfig: serverConfig})
	if err != nil {
		t.Fatal(err)
	}
	if err = srv.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	cl, err := client.New(client.Config{RemoteAddr: srv.Addr().String(), TLSConfig: &tls.Config{InsecureSkipVerify: true}, QUICConfig: clientConfig})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cl.Close() })
	if err = cl.ConnectContext(ctx); err != nil {
		t.Fatal(err)
	}
	local, err := cl.Conn()
	if err != nil {
		t.Fatal(err)
	}
	peer, err := srv.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = lquic.AwaitHandshake(ctx, peer); err != nil {
		t.Fatal(err)
	}
	return ctx, cl, local, peer
}

func exchange(t *testing.T, ctx context.Context, from, to *lquic.Conn, payload []byte) {
	t.Helper()
	st, err := from.OpenUniStreamSync(ctx)
	if err != nil {
		t.Fatal(err)
	}
	sent := make(chan error, 1)
	go func() {
		_, e := st.Write(payload)
		if e == nil {
			e = st.Close()
		}
		sent <- e
	}()
	rx, err := to.AcceptUniStream(ctx)
	if err != nil {
		t.Fatalf("accept: %v, from %v to %v", err, from.Err(), to.Err())
	}
	received := make(chan error, 1)
	var data []byte
	go func() { var e error; data, e = io.ReadAll(rx); received <- e }()
	for _, done := range []chan error{sent, received} {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-ctx.Done():
			t.Fatalf("transfer: %v, from %v to %v", ctx.Err(), from.Err(), to.Err())
		}
	}
	if !bytes.Equal(data, payload) {
		t.Fatalf("received %d bytes, want %d", len(data), len(payload))
	}
}

func TestVersionNegotiationAndControllers(t *testing.T) {
	const v1, v2 = lquic.QUICVersion1, lquic.QUICVersion2
	for _, tc := range []struct {
		cc, active     string
		client, server []uint32
		want           uint32
	}{
		{"", "newreno", []uint32{v1}, []uint32{v1}, v1},
		{"auto", "newreno", []uint32{v1, v2}, []uint32{v2}, v2},
		{"reno", "reno", []uint32{v1, v2}, []uint32{v1, v2}, v1},
		{"newreno", "newreno", []uint32{v1, v2}, []uint32{v2, v1}, v2},
		{"bbr", "bbr", []uint32{v2, v1}, []uint32{v1, v2}, v1},
		{"cubic", "cubic", []uint32{v1, v2}, []uint32{v2}, v2},
		{"bbr2", "bbr2", []uint32{v2, v1}, []uint32{v1}, v1},
		{"bbrv2", "bbr2", []uint32{v2}, []uint32{v2}, v2},
	} {
		t.Run(cmp.Or(tc.cc, "default"), func(t *testing.T) {
			a, b := &lquic.QUICConfig{CongestionControl: tc.cc}, &lquic.QUICConfig{CongestionControl: tc.cc}
			if err := lquic.ConfigureVersions(a, tc.client...); err != nil {
				t.Fatal(err)
			}
			if err := lquic.ConfigureVersions(b, tc.server...); err != nil {
				t.Fatal(err)
			}
			ctx, _, local, peer := newNativePair(t, a, b)
			if local.Version() != tc.want || peer.Version() != tc.want {
				t.Fatalf("versions %#x %#x want %#x", local.Version(), peer.Version(), tc.want)
			}
			for _, conn := range []*lquic.Conn{local, peer} {
				s := conn.Stats()
				if s.ActiveCongestionControl != tc.active || s.CongestionSwitches != 0 {
					t.Fatalf("initial controller %q, switches %d, want %q and 0", s.ActiveCongestionControl, s.CongestionSwitches, tc.active)
				}
			}
			exchange(t, ctx, local, peer, bytes.Repeat([]byte("version"), 7000))
			exchange(t, ctx, peer, local, []byte("reply"))
		})
	}
}

func TestValidatedMigration(t *testing.T) {
	q := &lquic.QUICConfig{EnableDatagrams: true}
	ctx, cl, a, b := newNativePair(t, q, q)
	old, cid := a.ActivePath(), a.DestinationConnectionID()
	if err := cl.Migrate(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if p := a.ActivePath(); p.Local == old.Local || p.Remote != old.Remote || bytes.Equal(cid, a.DestinationConnectionID()) {
		t.Fatalf("route or CID did not rotate: %v -> %v", old, p)
	}
	exchange(t, ctx, a, b, []byte("after rebinding"))
	if b.ActivePath().Remote != a.ActivePath().Local {
		t.Fatalf("routes disagree %v %v", a.ActivePath(), b.ActivePath())
	}
	if err := b.SendDatagram([]byte("migrated")); err != nil {
		t.Fatal(err)
	}
	if d, err := a.ReceiveDatagram(ctx); err != nil || string(d) != "migrated" {
		t.Fatalf("datagram %q %v", d, err)
	}
}
func TestMigrationDisabled(t *testing.T) {
	ctx, cl, a, b := newNativePair(t, nil, &lquic.QUICConfig{DisableActiveMigration: true})
	if err := cl.Migrate(ctx, nil); err == nil {
		t.Fatal("migration should be disabled")
	}
	exchange(t, ctx, a, b, []byte("old path"))
}
