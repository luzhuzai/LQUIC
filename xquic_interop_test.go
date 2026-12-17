package lquic_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"github.com/luzhuzai/LQUIC/client"
	"github.com/luzhuzai/LQUIC/http3"
	"github.com/luzhuzai/LQUIC/server"
)

// XQUIC_BIN points to the official XQUIC build/tests directory. Keeping these
// peers in separate processes also keeps the LQUIC library free of C bindings.
func xquicPeer(t *testing.T, name string, args ...string) (*exec.Cmd, *bytes.Buffer) {
	t.Helper()
	dir := os.Getenv("XQUIC_BIN")
	if dir == "" {
		t.Skip("set XQUIC_BIN to the directory containing test_client and test_server")
	}
	wd := t.TempDir()
	cert := testCertificate(t)
	key, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	for file, block := range map[string]*pem.Block{"server.crt": {Type: "CERTIFICATE", Bytes: cert.Certificate[0]}, "server.key": {Type: "PRIVATE KEY", Bytes: key}} {
		if err := os.WriteFile(filepath.Join(wd, file), pem.EncodeToMemory(block), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	t.Cleanup(cancel)
	bin, err := filepath.Abs(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = wd
	output := new(bytes.Buffer)
	cmd.Stdout = output
	cmd.Stderr = output
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if cmd.ProcessState == nil {
			_ = cmd.Process.Kill()
			_ = cmd.Wait()
		}
		if t.Failed() {
			t.Logf("XQUIC %s: %s", name, output)
			for _, file := range []string{"slog", "clog"} {
				b, _ := os.ReadFile(filepath.Join(wd, file))
				if len(b) > 0 {
					t.Logf("%s tail: %s", file, b[max(0, len(b)-4000):])
				}
			}
		}
	})
	return cmd, output
}

// Trust only this test's ephemeral certificate. The XQUIC test server
// uses P-256, so send a matching key share in the initial ClientHello.
func xquicClientTLS(t *testing.T, peer *exec.Cmd, proto string) *tls.Config {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(peer.Dir, "server.crt"))
	if err != nil {
		t.Fatal(err)
	}
	certs := x509.NewCertPool()
	if !certs.AppendCertsFromPEM(b) {
		t.Fatal("invalid peer certificate")
	}
	return &tls.Config{
		RootCAs: certs, ServerName: "localhost", NextProtos: []string{proto},
		CurvePreferences: []tls.CurveID{tls.SecP256r1MLKEM768, tls.CurveP256, tls.X25519},
	}
}

func TestXQUICServer(t *testing.T) {
	for _, proto := range []string{"transport", "h3"} {
		t.Run(proto, func(t *testing.T) {
			u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			addr := u.LocalAddr().String()
			port := strconv.Itoa(u.LocalAddr().(*net.UDPAddr).Port)
			u.Close()
			args := []string{"-a", "127.0.0.1", "-p", port, "-e", "-l", "d"}
			if proto == "h3" {
				// The default test_server response includes request pseudo-fields.
				// XQC_TEST_CASE_H3_PSEUDO_HEADER_ORDER_VALID emits a valid 200.
				args = append(args, "-x", "1019")
			}
			peer, _ := xquicPeer(t, "test_server", args...)
			// XQUIC's test server has no ready descriptor or RPC.
			time.Sleep(500 * time.Millisecond)
			ctx, cancel := context.WithTimeout(t.Context(), 6*time.Second)
			defer cancel()
			payload := bytes.Repeat([]byte("LQUIC+XQUIC"), 1500)
			tc := xquicClientTLS(t, peer, proto)
			var body io.ReadCloser
			if proto == "h3" {
				tr := http3.NewTransport(tc, nil)
				defer tr.Close()
				req, err := http.NewRequestWithContext(ctx, "POST", "https://"+addr+"/interop", bytes.NewReader(payload))
				if err != nil {
					t.Fatal(err)
				}
				resp, err := tr.RoundTrip(req)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != 200 {
					t.Fatalf("status = %d", resp.StatusCode)
				}
				body = resp.Body
				defer body.Close()
			} else {
				cl, err := client.New(client.Config{RemoteAddr: addr, TLSConfig: tc})
				if err != nil {
					t.Fatal(err)
				}
				defer cl.Close()
				if err = cl.ConnectContext(ctx); err != nil {
					t.Fatal(err)
				}
				stop := context.AfterFunc(ctx, func() { cl.Close() })
				defer stop()
				conn, err := cl.Conn()
				if err != nil {
					t.Fatal(err)
				}
				st, err := conn.OpenStreamSync(ctx)
				if err != nil {
					t.Fatal(err)
				}
				if n, err := st.Write(payload); err != nil || n != len(payload) {
					t.Fatalf("sent %d: %v", n, err)
				}
				if err := st.Close(); err != nil {
					t.Fatal(err)
				}
				body = st
			}
			got, err := io.ReadAll(body)
			if err != nil || !bytes.Equal(got, payload) {
				t.Fatalf("echo size %d, want %d: %v", len(got), len(payload), err)
			}
		})
	}
}

func TestXQUICClient(t *testing.T) {
	for _, proto := range []string{"transport", "h3"} {
		t.Run(proto, func(t *testing.T) {
			if os.Getenv("XQUIC_BIN") == "" {
				t.Skip("set XQUIC_BIN to the XQUIC binary directory")
			}
			tc := &tls.Config{NextProtos: []string{proto}, Certificates: []tls.Certificate{testCertificate(t)}}
			srv, err := server.New(server.Config{Addr: "127.0.0.1:0", TLSConfig: tc})
			if err != nil {
				t.Fatal(err)
			}
			if err := srv.Start(); err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			args := []string{"-F", "3", "-a", "127.0.0.1", "-p", strconv.Itoa(srv.Addr().(*net.UDPAddr).Port), "-s", "16500", "-E", "-1", "-l", "d", "-t", "5"}
			ctx, cancel := context.WithTimeout(t.Context(), 7*time.Second)
			defer cancel()
			result := make(chan error, 1)
			if proto == "transport" {
				args = append(args, "-T", "1")
				go func() {
					conn, err := srv.Accept(ctx)
					if err != nil {
						result <- err
						return
					}
					st, err := conn.AcceptStream(ctx)
					if err != nil {
						result <- fmt.Errorf("accept: %w (conn: %v)", err, conn.Err())
						return
					}
					n, err := io.Copy(st, st)
					if err == nil && n != 16500 {
						err = fmt.Errorf("received %d bytes", n)
					}
					if err == nil {
						err = st.Close()
					}
					result <- err
				}()
			} else {
				h3 := http3.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					n, err := io.Copy(w, r.Body)
					if err == nil && n != 16500 {
						err = fmt.Errorf("received %d bytes", n)
					}
					result <- err
				}), nil, nil)
				defer h3.Close()
				go func() { _ = h3.Serve(srv) }()
			}
			cmd, out := xquicPeer(t, "test_client", args...)
			if err := cmd.Wait(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-result:
				if err != nil {
					t.Error(err)
				}
			case <-ctx.Done():
				t.Error(ctx.Err())
			}
			if !bytes.Contains(out.Bytes(), []byte(">>>>>>>> pass:1")) {
				t.Error("peer did not confirm a byte-for-byte echo")
			}
		})
	}
}

// TestXQUICDatagramAndResumption uses the same external server process for
// both connections, so BoringSSL can resume using the first session ticket.
func TestXQUICDatagramAndResumption(t *testing.T) {
	if os.Getenv("XQUIC_BIN") == "" {
		t.Skip("set XQUIC_BIN to the XQUIC binary directory")
	}
	u, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	addr := u.LocalAddr().String()
	port := strconv.Itoa(u.LocalAddr().(*net.UDPAddr).Port)
	u.Close()
	peer, _ := xquicPeer(t, "test_server", "-a", "127.0.0.1", "-p", port, "-e", "-Q", "1200", "-U", "1", "-l", "d")
	time.Sleep(500 * time.Millisecond)
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	cache := &observedSessionCache{cache: tls.NewLRUClientSessionCache(8), puts: make(chan struct{}, 4)}
	tc := xquicClientTLS(t, peer, "transport")
	cfg := client.Config{RemoteAddr: addr, TLSConfig: tc, QUICConfig: &client.QUICConfig{EnableDatagrams: true}, SessionCache: cache, Enable0RTT: true}
	for i := range 2 {
		cl, err := client.New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer cl.Close()
		early := []byte("replay safe echo")
		if i == 1 {
			if err = cl.SubmitReplaySafeEarlyStream(early); err != nil {
				t.Fatal(err)
			}
		}
		if err = cl.ConnectContext(ctx); err != nil {
			t.Fatal(err)
		}
		conn, _ := cl.Conn()
		if i == 0 {
			// XQUIC's echo callback writes 0x31 into the first byte of each reply.
			d := append([]byte{0x31}, bytes.Repeat([]byte{0xa5, 0x11, 0x00}, 250)...)
			if err = conn.SendDatagram(d); err != nil {
				t.Fatal(err)
			}
			if got, err := conn.ReceiveDatagram(ctx); err != nil || !bytes.Equal(d, got) {
				t.Fatalf("DATAGRAM size %d, want %d: %v, %v", len(got), len(d), err, conn.Err())
			}
			select {
			case <-cache.puts:
			case <-ctx.Done():
				t.Fatal("missing ticket")
			}
		} else {
			if !conn.TLSConnectionState().DidResume {
				t.Fatal("XQUIC did not resume")
			}
			if !conn.Used0RTT() {
				t.Fatal("XQUIC did not accept 0-RTT")
			}
			st, err := conn.EarlyStream(0)
			if err != nil {
				t.Fatal(err)
			}
			stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
			defer stop()
			if got, e := io.ReadAll(st); e != nil || !bytes.Equal(got, early) {
				t.Fatalf("early response %q: %v", got, e)
			}
		}
	}
}
