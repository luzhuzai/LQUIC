// Command http3-quickstart makes one verified HTTP/3 request over loopback.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/luzhuzai/LQUIC/examples/internal/demotls"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
)

const greeting = "Hello from LQUIC!"

func main() {
	if err := run(context.Background(), os.Stdout); err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context, out io.Writer) (err error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()

	cert, roots, err := demotls.LoopbackCertificate()
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, greeting)
	})
	srv := http3.NewServer(mux, &tls.Config{Certificates: []tls.Certificate{cert}}, nil)

	// Bind once so the client can use the port assigned by the OS.
	ep, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: srv.TLSConfig})
	if err != nil {
		return err
	}
	if err := ep.Start(); err != nil {
		return err
	}
	defer ep.Close() // Also covers cancellation before Serve takes ownership.
	done := make(chan error, 1)
	go func() {
		done <- srv.Serve(ep)
		cancel()
	}()
	defer func() {
		err = errors.Join(err, srv.Close())
		if serveErr := <-done; !errors.Is(serveErr, http.ErrServerClosed) {
			err = errors.Join(err, serveErr)
		}
	}()

	tr := http3.NewTransport(&tls.Config{RootCAs: roots}, nil)
	defer tr.Close()
	client := &http.Client{Transport: tr}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+ep.Addr().String()+"/hello", nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.NegotiatedProtocol != "h3" {
		return errors.New("expected a verified TLS connection with ALPN h3")
	}
	if resp.Proto != "HTTP/3.0" || resp.StatusCode != http.StatusOK || string(body) != greeting {
		return fmt.Errorf("unexpected response: %s %d %q", resp.Proto, resp.StatusCode, body)
	}
	_, err = fmt.Fprintf(out, "%s %d\n%s\n", resp.Proto, resp.StatusCode, body)
	return err
}
