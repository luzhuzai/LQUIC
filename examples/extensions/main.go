// Command extensions demonstrates QUIC v2, RFC 9221 DATAGRAM, and reliable
// stream delivery using LQUIC's native transport implementation.
//
// Start the server with:
//
//	go run ./examples/extensions -mode server -cert cert.pem -key key.pem
//
// Then run the client in another terminal:
//
//	go run ./examples/extensions -mode client -server-name localhost -ca cert.pem
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"io"
	"log"
	"time"

	lquic "github.com/luzhuzai/LQUIC"
	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/examples/internal/demotls"
	"github.com/luzhuzai/LQUIC/server"
)

func main() {
	mode := flag.String("mode", "client", "client or server")
	addr := flag.String("addr", "127.0.0.1:4433", "QUIC listen or remote address")
	certFile := flag.String("cert", "", "server certificate PEM file")
	keyFile := flag.String("key", "", "server private key PEM file")
	serverName := flag.String("server-name", "localhost", "TLS server name")
	caFile := flag.String("ca", "", "client trust bundle in PEM format (default: system roots)")
	timeout := flag.Duration("timeout", 30*time.Second, "time allowed for a single exchange")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	var err error
	switch *mode {
	case "server":
		err = runServer(ctx, *addr, *certFile, *keyFile)
	case "client":
		err = runClient(ctx, *addr, *serverName, *caFile)
	default:
		log.Fatalf("unknown mode %q (expected client or server)", *mode)
	}
	if err != nil {
		log.Fatal(err)
	}
}

func extensionConfig() (*lquic.QUICConfig, error) {
	config := &lquic.QUICConfig{}
	if err := lquic.ConfigureVersions(config, lquic.QUICVersion2); err != nil {
		return nil, err
	}
	if err := lquic.EnableDatagrams(config); err != nil {
		return nil, err
	}
	return config, nil
}

func runServer(ctx context.Context, addr, certFile, keyFile string) error {
	if certFile == "" || keyFile == "" {
		return fmt.Errorf("server mode requires -cert and -key")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("load server certificate: %w", err)
	}
	config, err := extensionConfig()
	if err != nil {
		return err
	}
	srv, err := server.New(server.Config{
		Addr: addr, TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, QUICConfig: config,
	})
	if err != nil {
		return err
	}
	if err := srv.Start(); err != nil {
		return err
	}
	defer srv.Close()
	return serve(ctx, srv)
}

func serve(ctx context.Context, srv *server.Server) error {
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	log.Printf("listening for QUIC v2 on %s", srv.Addr())
	conn, err := srv.Accept(ctx)
	if err != nil {
		return err
	}
	if err := lquic.AwaitHandshake(ctx, conn); err != nil {
		return err
	}
	message, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		return err
	}
	if err := conn.SendDatagram(append([]byte("echo: "), message...)); err != nil {
		return err
	}
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return err
	}
	if _, err := io.Copy(stream, stream); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	// FIN only queues the last stream frame. Keep the UDP socket open
	// until the echo has been acknowledged or the exchange times out.
	return srv.Shutdown(ctx)
}

func runClient(ctx context.Context, addr, serverName, caFile string) error {
	config, err := extensionConfig()
	if err != nil {
		return err
	}
	roots, err := demotls.Roots(caFile)
	if err != nil {
		return err
	}
	cl, err := client.New(client.Config{
		RemoteAddr: addr,
		TLSConfig:  &tls.Config{ServerName: serverName, RootCAs: roots},
		QUICConfig: config,
	})
	if err != nil {
		return err
	}
	defer cl.Close()
	if err := cl.ConnectContext(ctx); err != nil {
		return err
	}
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()
	conn, err := cl.Conn()
	if err != nil {
		return err
	}
	if err := conn.SendDatagram([]byte("telemetry")); err != nil {
		return err
	}
	response, err := conn.ReceiveDatagram(ctx)
	if err != nil {
		return err
	}
	if string(response) != "echo: telemetry" {
		return fmt.Errorf("unexpected DATAGRAM echo %q", response)
	}
	log.Printf("DATAGRAM response: %s", response)

	stream, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return err
	}
	const payload = "reliable stream payload"
	if _, err := io.WriteString(stream, payload); err != nil {
		return err
	}
	if err := stream.Close(); err != nil {
		return err
	}
	echo, err := io.ReadAll(io.LimitReader(stream, int64(len(payload)+1)))
	if err != nil {
		return err
	}
	if string(echo) != payload {
		return fmt.Errorf("unexpected stream echo %q", echo)
	}
	log.Printf("stream response: %s", echo)
	return nil
}
