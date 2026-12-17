package lquic_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
)

func TestPublicConnectionConfigErrors(t *testing.T) {
	cfg := lquic.ConnConfig{
		Role:       lquic.ClientRole,
		TLSConfig:  &tls.Config{ServerName: "localhost", NextProtos: []string{"test-packet-loop"}},
		PeerConnID: []byte("initial0"),
		Version:    lquic.Version1,
		Versions:   []lquic.Version{lquic.Version2},
	}
	if _, err := lquic.NewConnection(cfg); !errors.Is(err, lquic.ErrVersionNegotiation) {
		t.Fatalf("inconsistent version offer: %v", err)
	}
	cfg.Versions = []lquic.Version{lquic.Version1}
	cfg.TransportParameters.ActiveConnectionIDLimit = 1
	if _, err := lquic.NewConnection(cfg); !errors.Is(err, lquic.ErrTransportParameter) {
		t.Fatalf("invalid active CID limit: %v", err)
	}
	cfg.Role = lquic.ServerRole
	cfg.TransportParameters = lquic.TransportParameters{}
	cfg.InitialDestinationCID = cfg.PeerConnID
	cfg.EarlyStreams = []lquic.EarlyStream{{Data: []byte("client only")}}
	if _, err := lquic.NewConnection(cfg); err == nil {
		t.Fatal("server accepted a local 0-RTT submission")
	}
}

// Exercise the same API available to an external application that owns packet
// delivery. There are no UDP sockets, packet-loop goroutines or internal imports.
func TestPublicConnectionPacketLoop(t *testing.T) {
	cert := testCertificate(t)
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	for _, tc := range []struct {
		name        string
		version     lquic.Version
		wireVersion uint32
		withPath    bool
		retryHello  bool
	}{
		{"v1", lquic.Version1, lquic.QUICVersion1, false, false},
		{"v2", lquic.Version2, lquic.QUICVersion2, true, false},
		{"v1_HelloRetryRequest", lquic.Version1, lquic.QUICVersion1, true, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
			defer cancel()
			dcid, clientID, serverID := []byte("initial0"), []byte("client00"), []byte("server00")
			clientAddr := netip.MustParseAddrPort("192.0.2.1:50000")
			serverAddr := netip.MustParseAddrPort("192.0.2.2:443")
			const protocol = "test-packet-loop"
			start := func(role lquic.Role) *lquic.Conn {
				t.Helper()
				cfg := lquic.ConnConfig{
					Role: role, Version: tc.version, Versions: []lquic.Version{tc.version},
					TLSConfig:             &tls.Config{NextProtos: []string{protocol}},
					InitialDestinationCID: dcid,
					TransportParameters: lquic.TransportParameters{
						InitialMaxData: 4, InitialMaxStreamsBidi: 1,
						InitialMaxStreamDataBidiLocal: 4, InitialMaxStreamDataBidiRemote: 4,
						AckDelayExponent: 3, MaxAckDelay: 25,
					},
					Streams:         lquic.StreamConfig{MaxBufferedBytes: 16, MaxStreamBufferedBytes: 8},
					EnableDatagrams: true,
				}
				if role == lquic.ClientRole {
					cfg.LocalConnID, cfg.PeerConnID = clientID, dcid
					cfg.TLSConfig.ServerName = "localhost"
					cfg.TLSConfig.RootCAs = roots
				} else {
					cfg.LocalConnID, cfg.PeerConnID = serverID, clientID
					cfg.TLSConfig.Certificates = []tls.Certificate{cert}
				}
				// The client offers an X25519 share, but the server only
				// supports P-256. Completing this exchange needs a second
				// ClientHello at a nonzero Initial CRYPTO offset.
				if tc.retryHello {
					cfg.TLSConfig.CurvePreferences = []tls.CurveID{tls.CurveP256}
					if role == lquic.ClientRole {
						cfg.TLSConfig.CurvePreferences = []tls.CurveID{tls.X25519, tls.CurveP256}
					}
				}
				conn, err := lquic.NewConnection(cfg)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close(nil) })
				if err = conn.Start(ctx); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			server, client := start(lquic.ServerRole), start(lquic.ClientRole)
			transfer := func(from, to *lquic.Conn, route lquic.Path) int {
				t.Helper()
				if err := from.OnTimer(time.Now()); err != nil {
					t.Fatal(err)
				}
				if !tc.withPath {
					packets := from.DrainDatagrams()
					for _, p := range packets {
						if err := to.HandleDatagram(p); err != nil {
							t.Fatal(err)
						}
					}
					return len(packets)
				}
				var packets []lquic.OutboundDatagram = from.DrainPathDatagrams()
				for _, p := range packets {
					if p.Path != (lquic.Path{}) && p.Path != route {
						t.Fatalf("unexpected outbound path %+v", p.Path)
					}
					incoming := lquic.Path{Local: route.Remote, Remote: route.Local}
					if err := to.HandleDatagramFrom(p.Data, incoming, p.ECN); err != nil {
						t.Fatal(err)
					}
				}
				return len(packets)
			}
			pump := func() {
				t.Helper()
				for n := 0; n < 128; n++ {
					sent := transfer(client, server, lquic.Path{Local: clientAddr, Remote: serverAddr})
					sent += transfer(server, client, lquic.Path{Local: serverAddr, Remote: clientAddr})
					if sent == 0 {
						return
					}
				}
				t.Fatal("packet loop did not become idle")
			}
			pump()
			for _, c := range []*lquic.Conn{client, server} {
				if c.State() != lquic.StateEstablished || !c.HandshakeConfirmed() || c.Version() != tc.wireVersion {
					t.Fatalf("handshake state=%v confirmed=%t version=%x err=%v", c.State(), c.HandshakeConfirmed(), c.Version(), c.Err())
				}
				params, ok := c.PeerTransportParameters()
				var vi *lquic.VersionInformation = params.VersionInformation
				if !ok || vi == nil || vi.Chosen != tc.version || params.InitialMaxStreamsUni != 0 {
					t.Fatalf("peer parameters %+v", params)
				}
			}
			if !bytes.Equal(client.DestinationConnectionID(), serverID) {
				t.Fatal("client did not adopt server CID")
			}
			state := client.TLSConnectionState()
			if len(state.VerifiedChains) == 0 || state.NegotiatedProtocol != protocol {
				t.Fatal("missing verified TLS chain or ALPN")
			}
			if _, err := client.OpenStream(true); !errors.Is(err, lquic.ErrPeerStreamLimit) {
				t.Fatalf("zero uni credit: %v", err)
			}
			st, err := client.OpenStreamSync(ctx)
			if err != nil {
				t.Fatal(err)
			}
			priority := lquic.StreamPriority{Urgency: 1, Incremental: true}
			if err = st.SetPriority(priority.Urgency, priority.Incremental); err != nil || st.Priority() != priority {
				t.Fatalf("priority=%v err=%v", st.Priority(), err)
			}
			if n, err := client.SendStream(st.ID(), []byte("ping"), true); err != nil || n != 4 {
				t.Fatalf("request: %d %v", n, err)
			}
			if _, err = client.SendStream(st.ID(), []byte("x"), true); !errors.Is(err, lquic.ErrStreamClosed) {
				t.Fatalf("send after FIN: %v", err)
			}
			pump()
			peer, err := server.AcceptStream(ctx)
			if err != nil {
				t.Fatal(err)
			}
			read := func(stream *lquic.Stream, want string) {
				t.Helper()
				size, ok := stream.ReceiveFinalSize()
				if !ok || size != uint64(len(want)) {
					t.Fatalf("missing FIN for %q", want)
				}
				got, err := io.ReadAll(stream)
				if err != nil || string(got) != want {
					t.Fatalf("read %q, want %q: %v", got, want, err)
				}
			}
			read(peer, "ping")
			if n, err := server.SendStream(peer.ID(), []byte("pong"), false); err != nil || n != 4 {
				t.Fatalf("reply: %d %v", n, err)
			}
			if _, err = server.SendStream(peer.ID(), []byte("x"), false); !errors.Is(err, lquic.ErrWouldBlock) {
				t.Fatalf("exhausted stream credit: %v", err)
			}
			if err = peer.Close(); err != nil {
				t.Fatal(err)
			}
			if err = server.SendDatagram([]byte("telemetry")); err != nil {
				t.Fatal(err)
			}
			pump()
			read(st, "pong")
			if d, err := client.ReceiveDatagram(ctx); err != nil || string(d) != "telemetry" {
				t.Fatalf("datagram %q: %v", d, err)
			}
			if err = client.CloseWithTransportError(0, 0, ""); err != nil {
				t.Fatal(err)
			}
			pump()
			if server.State() != lquic.StateDraining {
				t.Fatalf("server state %v, err=%v", server.State(), server.Err())
			}
		})
	}
}
