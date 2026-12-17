// Command quic-lb runs a native LQUIC server and client on loopback. It
// verifies that the server routes rotated destination IDs to one connection.
// Run with go run ./examples/quic-lb to use an ephemeral trusted certificate.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/examples/internal/demotls"
	"github.com/luzhuzai/LQUIC/routingcid"
	"github.com/luzhuzai/LQUIC/server"
)

func main() {
	cert := flag.String("cert", "", "server certificate PEM (default: generate in memory)")
	key := flag.String("key", "", "server private key PEM")
	ca := flag.String("ca", "", "trust bundle for a supplied server certificate (default: system roots)")
	name := flag.String("server-name", "localhost", "TLS server name")
	flag.Parse()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	if err := run(ctx, *cert, *key, *ca, *name); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, certFile, keyFile, caFile, name string) error {
	roots, err := demotls.Roots(caFile)
	if err != nil {
		return err
	}
	var cert tls.Certificate
	switch {
	case certFile == "" && keyFile == "" && caFile == "":
		cert, roots, err = demotls.LoopbackCertificate()
	case certFile != "" && keyFile != "":
		cert, err = tls.LoadX509KeyPair(certFile, keyFile)
	default:
		return errors.New("supply -cert and -key together when using custom credentials")
	}
	if err != nil {
		return err
	}
	// In deployment, only the server and its load balancer share this key.
	// Keep it inside this process so the demonstration can inspect the IDs.
	config := routingcid.Config{ServerID: []byte{1}, Key: make([]byte, 16), NonceLen: 15, ConfigID: 1}
	if _, err = rand.Read(config.Key); err != nil {
		return err
	}
	generator, err := routingcid.New(config)
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{
		Addr:                     "127.0.0.1:0",
		TLSConfig:                &tls.Config{Certificates: []tls.Certificate{cert}},
		ConnectionIDGenerator:    generator,
		RequireAddressValidation: true,
	})
	if err != nil {
		return err
	}
	if err = srv.Start(); err != nil {
		return err
	}
	defer srv.Close()
	cl, err := client.New(client.Config{
		RemoteAddr: srv.Addr().String(),
		TLSConfig:  &tls.Config{ServerName: name, RootCAs: roots},
	})
	if err != nil {
		return err
	}
	defer cl.Close()
	if err = cl.ConnectContext(ctx); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = cl.Close(); _ = srv.Close() })
	defer stop()
	outgoing, err := cl.Conn()
	if err != nil {
		return err
	}
	incoming, err := srv.Accept(ctx)
	if err != nil {
		return err
	}
	if err = lquic.AwaitHandshake(ctx, incoming); err != nil {
		return err
	}

	seen := make(map[string]bool)
	check := func(stage string, cid []byte) error {
		id, err := routingcid.Decode(cid, config.ConfigID, len(config.ServerID), config.NonceLen, config.Key)
		if err != nil {
			return fmt.Errorf("%s CID: %w", stage, err)
		}
		if !bytes.Equal(id, config.ServerID) || seen[string(cid)] {
			return fmt.Errorf("misrouted or reused %s CID", stage)
		}
		seen[string(cid)] = true
		log.Printf("%s CID %x routes to server %x", stage, cid, id)
		return nil
	}
	params, ok := outgoing.PeerTransportParameters()
	if !ok || !bytes.Equal(params.InitialSourceCID, outgoing.DestinationConnectionID()) {
		return errors.New("unexpected initial server CID")
	}
	if err = check("Retry", params.RetrySourceCID); err != nil {
		return err
	}

	// Five rotations exhaust the initial spare pool and require the server
	// to replenish retired CIDs. The server accepts only one connection.
	for round := 0; round <= 5; round++ {
		stage := "Initial"
		if round != 0 {
			if err = rotate(ctx, outgoing); err != nil {
				return err
			}
			stage = fmt.Sprintf("rotation %d", round)
		}
		if err = check(stage, outgoing.DestinationConnectionID()); err != nil {
			return err
		}
		if err = echo(ctx, outgoing, incoming, stage); err != nil {
			return err
		}
	}
	if err = srv.Shutdown(ctx); err != nil {
		return err
	}
	log.Print("verified six stream echoes on one connection")
	return nil
}

func rotate(ctx context.Context, conn *lquic.Conn) error {
	ticker := time.NewTicker(5 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := conn.RotateConnectionID(); !errors.Is(err, lquic.ErrNoSpareCID) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func echo(ctx context.Context, outgoing, incoming *lquic.Conn, payload string) error {
	stream, err := outgoing.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	if _, err = io.WriteString(stream, payload); err != nil {
		return err
	}
	if err = stream.Close(); err != nil {
		return err
	}
	peer, err := incoming.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if _, err = io.Copy(peer, peer); err != nil {
		return err
	}
	if err = peer.Close(); err != nil {
		return err
	}
	got, err := io.ReadAll(stream)
	if err != nil {
		return err
	}
	if string(got) != payload {
		return fmt.Errorf("unexpected echo %q for %q", got, payload)
	}
	return nil
}
