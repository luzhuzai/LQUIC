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

func TestMultipathUDP(t *testing.T) {
	for _, enabled := range []bool{true, false} {
		name := "negotiated"
		if !enabled {
			name = "fallback"
		}
		t.Run(name, func(t *testing.T) {
			cfg := &lquic.QUICConfig{Multipath: &multipath.Config{MaxPaths: 2, Policy: multipath.RoundRobin}, EnableDatagrams: true}
			var sq *lquic.QUICConfig
			if enabled {
				sq = cfg
			}
			srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{retryTestCertificate(t)}}, QUICConfig: sq})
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
			a, _ := cl.Conn()
			b, err := srv.Accept(ctx)
			if err != nil {
				t.Fatal(err)
			}
			id, err := cl.AddPath(ctx, nil)
			if !enabled {
				if !errors.Is(err, multipath.ErrUnsupported) || a.MultipathNegotiated() {
					t.Fatal("absent peer parameter did not disable MP")
				}
				return
			}
			if err != nil || id != 1 {
				t.Fatalf("add path %d: %v, client %v, server %v, paths %+v %+v", id, err, a.Err(), b.Err(), a.Paths(), b.Paths())
			}
			wait := func(conn *lquic.Conn, state multipath.PathState) {
				t.Helper()
				for {
					paths := conn.Paths()
					if len(paths) == 2 && paths[1].State == state {
						return
					}
					select {
					case <-time.After(3 * time.Millisecond):
					case <-ctx.Done():
						t.Fatalf("paths %+v, errors %v %v", paths, a.Err(), b.Err())
					}
				}
			}
			wait(b, multipath.PathValidated)
			data := bytes.Repeat([]byte("multi"), 18000)
			tx, err := a.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			done := make(chan error, 1)
			go func() {
				_, e := tx.Write(data)
				if e == nil {
					e = tx.Close()
				}
				done <- e
			}()
			rx, err := b.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			go func() {
				msg, e := io.ReadAll(rx)
				if e == nil && !bytes.Equal(data, msg) {
					e = errors.New("reassembled data mismatch")
				}
				done <- e
			}()
			for range 2 {
				select {
				case e := <-done:
					if e != nil {
						t.Fatal(e)
					}
				case <-ctx.Done():
					t.Fatalf("timeout, paths %+v %+v errors %v %v", a.Paths(), b.Paths(), a.Err(), b.Err())
				}
			}
			if a.Paths()[1].PacketsSent < 12 || b.Paths()[1].PacketsReceived < 12 {
				t.Fatalf("data not striped: %+v %+v", a.Paths(), b.Paths())
			}
			if err = a.SetPathBackup(id, true); err != nil {
				t.Fatal(err)
			}
			wait(b, multipath.PathBackup)
			if err = a.SetPathBackup(id, false); err != nil {
				t.Fatal(err)
			}
			wait(b, multipath.PathValidated)
			if err = a.ClosePath(id, 0); err != nil {
				t.Fatal(err)
			}
			wait(b, multipath.PathAbandoned)
			if _, err = cl.AddPath(ctx, nil); !errors.Is(err, multipath.ErrNoPath) {
				t.Fatal("abandoned ID reused", err)
			}
			if err = b.SendDatagram([]byte("still live")); err != nil {
				t.Fatal(err)
			}
			if packet, e := a.ReceiveDatagram(ctx); e != nil || string(packet) != "still live" {
				t.Fatalf("fallback failed %q %v", packet, e)
			}
		})
	}
}
