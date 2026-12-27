# LQUIC

**English** · [简体中文](README.zh-CN.md)

[![Native QUIC](https://github.com/luzhuzai/LQUIC/actions/workflows/native.yml/badge.svg?branch=main)](https://github.com/luzhuzai/LQUIC/actions/workflows/native.yml)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![MIT License](https://img.shields.io/badge/license-MIT-238636)](LICENSE)

**QUIC v1, QUIC v2 and HTTP/3 in pure Go.** Serve an existing `http.Handler` over HTTP/3, exchange streams and datagrams on the same QUIC connection, or drive the protocol directly from your UDP event loop.

[Quick start](#quick-start) · [HTTP/3](#http3) · [Native QUIC](#native-quic) · [Configuration](#configuration) · [Protocol support](#protocol-support) · [Interoperability](#interoperability) · [Security](SECURITY.md)

## Quick start

The [main module](go.mod) requires Go 1.26.0 or later and suggests Go 1.27.5. Run a client and server on loopback with an ephemeral certificate. The example verifies the server identity and needs no external service.

```sh
git clone https://github.com/luzhuzai/LQUIC.git
cd LQUIC
go mod download
go run ./examples/quic-lb
```

The [QUIC-LB example](examples/quic-lb/server.go) checks that the Retry and Initial connection IDs route to the same server. It then rotates the connection ID five times without reconnecting. Look for `verified six stream echoes on one connection`.

Try two more local exchanges from the repository root. The first sends a datagram and echoes a message on a reliable QUIC v2 stream. The second starts an HTTP/3 response before the upload finishes and checks trailers in both directions.

```sh
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
go test -count=1 -v -run '^TestStreamingDuplexAndTrailers$' ./http3
```

### Use LQUIC in another Go module

The module path is `github.com/luzhuzai/LQUIC` and the root package is `lquic`. From the root of the clone, create a sibling module for the HTTP/3 example.

```sh
revision=$(git rev-parse HEAD)
cd ..
mkdir lquic-demo
cd lquic-demo
go mod init example.com/lquic-demo
go get "github.com/luzhuzai/LQUIC@$revision"
mkdir server client
```

For local development, run `go mod edit -replace=github.com/luzhuzai/LQUIC=../LQUIC` before `go get`. Run `go mod tidy` after adding the imports.

## HTTP/3

Import `"github.com/luzhuzai/LQUIC/http3"` and pass an `http.Handler` to `http3.NewServer`. On the client, use `http3.NewTransport` as the `http.RoundTripper` for an `http.Client`. Both constructors select the `h3` ALPN. The client sends HTTPS requests over UDP and does not fall back to TCP.

```go
func serve(addr string, handler http.Handler, cfg *tls.Config) error {
	return http3.NewServer(handler, cfg, nil).ListenAndServe(addr)
}

func newClient(cfg *tls.Config) *http.Client {
	return &http.Client{
		Transport: http3.NewTransport(cfg, nil),
		Timeout:   5 * time.Second,
	}
}
```

<details>
<summary><strong>Run a complete HTTP/3 server and client on localhost</strong></summary>

In `lquic-demo`, use OpenSSL with `-addext` support to generate a one-day test certificate. Keep `key.pem` local and out of version control.

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1" \
  -keyout key.pem -out cert.pem
```

**Server** · Save as `server/main.go`. The server listens on UDP `127.0.0.1:4433`.

```go
package main

import (
	"crypto/tls"
	"fmt"
	"log"
	"net/http"

	"github.com/luzhuzai/LQUIC/http3"
)

func main() {
	cert, err := tls.LoadX509KeyPair("cert.pem", "key.pem")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /hello", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "Hello from LQUIC")
	})
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}}
	srv := http3.NewServer(mux, cfg, nil)
	log.Fatal(srv.ListenAndServe("127.0.0.1:4433"))
}
```

**Client** · Save as `client/main.go`. This client trusts only the certificate above. For a service with a certificate trusted by the operating system, use `http3.NewTransport(nil, nil)`.

```go
package main

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"github.com/luzhuzai/LQUIC/http3"
)

func main() {
	pem, err := os.ReadFile("cert.pem")
	if err != nil {
		log.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		log.Fatal("invalid cert.pem")
	}

	tr := http3.NewTransport(&tls.Config{RootCAs: roots}, nil)
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	resp, err := client.Get("https://127.0.0.1:4433/hello")
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	fmt.Println(resp.Proto, resp.StatusCode)
	if _, err := io.Copy(os.Stdout, resp.Body); err != nil {
		log.Print(err)
	}
}
```

From `lquic-demo`, run `go mod tidy` and then `go run ./server`. In a second terminal, run `go run ./client` from the same directory. Expect the following output.

```text
HTTP/3.0 200
Hello from LQUIC
```

Stop the server with Ctrl+C.

</details>

Reuse the transport across requests so they share the connection pool. Close each response body. Both the server and transport expose `Shutdown(ctx)` to drain in-flight requests. Set `ConnectHandler` to accept CONNECT tunnels and `OnPush` on the client to accept server pushes.

See the [HTTP/3 guide](http3/README.md) for [request limits and priorities](http3/README.md#request-limits-and-priority), [QPACK](http3/README.md#qpack), [CONNECT tunnels](http3/README.md#connect-tunnels) and [WebTransport](http3/README.md#webtransport). The [streaming tests](http3/streaming_test.go) show full-duplex bodies, server push and cancellation on a shared connection.

## Native QUIC

Use [client](client) and [server](server) for application protocols that define their own message format. The endpoints must agree on an application protocol (ALPN). Both default to `lquic`.

| Step | Client | Server |
| --- | --- | --- |
| Create | `client.New(client.Config{RemoteAddr: addr, TLSConfig: tlsCfg})` | `server.New(server.Config{Addr: addr, TLSConfig: tlsCfg})` |
| Connect | Call `cl.ConnectContext(ctx)` and then `cl.Conn()` | Call `srv.Start()`, then `srv.Accept(ctx)`. Wait for `lquic.AwaitHandshake(ctx, conn)` before processing ordinary requests. |
| Exchange data | `conn.OpenStreamSync(ctx)` opens a bidirectional stream | `conn.AcceptStream(ctx)` waits for the peer to open a stream |
| Finish | Reuse the connection or call `cl.Close()` | `srv.Shutdown(ctx)` waits for acknowledgments. `srv.Close()` closes the socket immediately. |

Use **streams** for ordered, reliable bytes. For updates that can tolerate loss, call `lquic.EnableDatagrams(q)` on both sides before connecting. Check `conn.DatagramsEnabled()` after the handshake, then use `SendDatagram` and `ReceiveDatagram(ctx)`. Oversized messages return an error. A full receive queue can drop datagrams. See the [two-process QUIC v2 example](examples/extensions/README.md).

<details>
<summary><strong>Echo a message on a bidirectional stream</strong></summary>

The peer reads to EOF, echoes the bytes and closes its send side. Calling `st.Close()` ends local writes and still allows reads. The context passed to `OpenStreamSync` only covers stream creation. Use `SetReadDeadline`, `SetWriteDeadline` or `SetDeadline` for stream I/O. Expiration returns an error matching `os.ErrDeadlineExceeded`. A zero time clears the deadline. After a partial write, retry only the unsent bytes. This example owns the entire connection, so it closes the client to interrupt blocked I/O on cancellation.

```go
package echo

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"

	"github.com/luzhuzai/LQUIC/client"
)

func Echo(ctx context.Context, addr, name string, roots *x509.CertPool, body []byte) ([]byte, error) {
	cl, err := client.New(client.Config{
		RemoteAddr: addr,
		TLSConfig:  &tls.Config{ServerName: name, RootCAs: roots},
	})
	if err != nil {
		return nil, err
	}
	defer cl.Close()
	if err := cl.ConnectContext(ctx); err != nil {
		return nil, err
	}
	conn, err := cl.Conn()
	if err != nil {
		return nil, err
	}
	st, err := conn.OpenStreamSync(ctx)
	if err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() { _ = cl.Close() })
	defer stop()
	if _, err := st.Write(body); err != nil {
		return nil, err
	}
	if err := st.Close(); err != nil {
		return nil, err
	}
	reply, err := io.ReadAll(io.LimitReader(st, int64(len(body))+1))
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(reply, body) {
		return nil, errors.New("unexpected echo")
	}
	return reply, nil
}
```

When the last bytes are ready, `st.WriteFinal(body)` submits them together with FIN. The same flow control and write deadlines apply as for `Write`. FIN is set only if the whole slice is accepted. A successful call ends the send direction, so omit the subsequent `Close`.

On a shared connection, use `st.CancelRead(code)` and `st.CancelWrite(code)` to cancel one stream. `ResetCode()` and `StopCode()` expose the peer's application error codes.

</details>

### Bring your own UDP loop

[`lquic.NewConnection`](connection.go) lets the caller own the socket and timers. Supply the role, TLS configuration, connection IDs and transport parameters. The [in-memory packet loop](connection_test.go) demonstrates the public API.

1. Call `Start(ctx)` once. Send the packets returned by `DrainDatagrams()`.
2. Pass received UDP payloads to `HandleDatagram`. Schedule `OnTimer(now)` for `NextDeadline()`. A zero deadline means no timer is due.
3. Drain pending packets and refresh the deadline after input, application writes and timer events. Keep driving the loop while stream operations block.

For migration, multiple paths or ECN, use `HandleDatagramFrom` and `DrainPathDatagrams` to preserve path metadata.

## Configuration

Import the root package with `import lquic "github.com/luzhuzai/LQUIC"`. Native endpoints and HTTP/3 share [`lquic.QUICConfig`](lquic.go). Call `q.Validate()` to check settings without opening a socket. Both managed endpoints reject invalid settings with `lquic.ErrInvalidConfig` and fill in these defaults. To advertise an explicit zero stream limit, set `ConnConfig.TransportParameters` in the packet API.

| Setting | Default | How to change it |
| --- | --- | --- |
| QUIC version | Start with v1, support v2 | `lquic.ConfigureVersions(q, lquic.QUICVersion2, lquic.QUICVersion1)` prefers v2. Pass one version to pin it. |
| Congestion control | `newreno` | Other fixed choices are `reno`, `cubic`, `bbr` and `bbr2`. Experimental [`auto`](docs/controller-selection.md#unknown-or-changing-conditions) switches between NewReno and BBRv1. |
| Initial receive credit | 16 MiB per connection, 1 MiB per stream | `InitialMaxData`, `InitialMaxStreamData*` |
| Receive buffer limits | 32 MiB per connection, 1 MiB per stream | `MaxBufferedBytes`, `MaxStreamBufferedBytes`. `AutoTuneReceiveWindow` allows windows to grow within those limits. |
| Incoming streams | 100 bidirectional, 100 unidirectional | `InitialMaxStreamsBidi`, `InitialMaxStreamsUni` |
| Server connections | 1,000 | `server.Config.MaxConnections` |
| Timeouts | 30 s idle, 10 s to connect | `MaxIdleTimeout`, `client.Config.ConnectTimeout`. An explicit `ConnectContext` deadline takes precedence. |
| UDP payload | Initially 1,200 bytes | Leave `MaxDatagramSize` at zero to allow discovery on supported single-path sockets. Account for protocol overhead when sizing application datagrams. |

### Timeouts and tracing

`HandshakeTimeout` bounds a handshake on either endpoint. `KeepAlivePeriod` schedules a PING on an idle, confirmed connection and waits for peer activity before scheduling another. Both default to zero (disabled). Set nonzero values of at least one millisecond. The effective period is capped at half the negotiated idle timeout, with a one-millisecond minimum.

Use `errors.As(err, &attempt)` with `var attempt *client.ConnectError` to inspect the failed stage (resolve, dial or handshake). `errors.Is(err, lquic.ErrHandshakeTimeout)` identifies an expired handshake budget. DNS and socket setup also honor caller cancellation.

For a trace, call `rec, err := qlog.New(w, 4096)` from [the qlog package](qlog) with a dedicated `io.Writer`. Check the error and set `q.QLog = rec` before creating the endpoint. After shutdown, check `rec.Close()` before closing the writer. `rec.Dropped()` includes events lost to backpressure or write failures. Use separate recorders for client and server. Traces exclude application bytes and keys but contain timing and size information. Restrict access to them.

Use `q.Logger` for optional structured setup failures at debug level and HTTP/3 handler panics at error level. Keep the logger fast. Inspect `conn.Stats().KeepAliveProbes` and `conn.Stats().DatagramsDropped` for queued probes and full inbound datagram queues.

### Tuning and diagnostics

- **Priorities.** `lquic.SetStreamPriority(st, urgency, incremental)` accepts urgency 0 (highest) through 7. Incremental streams with equal urgency take turns.
- **Migration.** `cl.Migrate(ctx, nil)` changes the local port. `cl.MigrateToPreferredAddress(ctx)` uses the server's preferred address. Set `RequireAddressValidation` on the server to enable Retry. [Routing tests](client/cid_integration_test.go) cover token reuse and connection ID rotation.
- **HTTP/3 limits.** `MaxConcurrentRequests` caps outstanding requests across connections, including incomplete headers. `ReadHeaderTimeout` bounds header reads. Start from `http3.DefaultQPACKConfig()` to adjust table capacity or add `NeverIndex` fields.
- **Request timing.** Set `QUICConfig.StreamTrace` to observe stream creation, queue admission, successful UDP writes, incoming STREAM frames, handler completion and pacing delays. Callbacks can run concurrently under protocol locks. Return promptly and avoid calling stream or connection methods. The [standalone latency experiment](experiments/latency/README.md) records per-request T0–T9 samples and exports CSV. Use the [existing benchmarks](benchmarks/README.md) for acceptance.
- **Metrics.** [`conn.Stats()`](internal/transport/stats.go) reports RTT, congestion window, bytes, losses, PTO and MTU probes. `EnablePerformanceStats` adds queue counters and wait histograms. Use `tr.ConnectionStats("127.0.0.1:4433")` for a pooled connection and [`srv.Stats()`](http3/shutdown.go) for active, peak and rejected HTTP/3 requests.

### Session resumption and 0-RTT

**Early data can be replayed.** Only submit operations that are safe to repeat. Applications must handle deduplication across servers. See [RFC 9001 §9.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-9.2) and the [resumption tests](zero_rtt_test.go).

On native clients, share a `client.NewSessionCache(64)` across instances, enable `Enable0RTT` and call `SubmitReplaySafeEarlyStream` before connecting. Read the response from `conn.EarlyStream(i)` after the handshake. Without a usable ticket, or if the server rejects early data, LQUIC sends the submission at 1-RTT. Check `conn.Used0RTT()` to distinguish accepted early data from resumption alone.

The server must enable `Enable0RTT` and explicitly approve the session in `EarlyDataPolicy`. Check `st.WasEarlyData()` before acting on a stream.

## Protocol support

Go's `crypto/tls.QUICConn` handles the TLS 1.3 handshake and key events. LQUIC implements packet protection, transport and HTTP/3 in Go. The library requires no C bindings or external QUIC engine.

| Component | Features | Specifications |
| --- | --- | --- |
| [QUIC transport](internal/transport) | Streams, flow control, migration, version negotiation, v1 and v2 | [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000), [9368](https://www.rfc-editor.org/rfc/rfc9368), [9369](https://www.rfc-editor.org/rfc/rfc9369) |
| [TLS](internal/tlsquic) and [packet protection](internal/packetprotection) | Session tickets, early data and key updates | [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) |
| [Loss recovery](internal/recovery) and [congestion control](internal/congestion) | ACK processing, RTT estimation, probe timeouts and pacing | [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002) |
| [Extensions](extensions.go) | Unreliable datagrams and [path MTU discovery](internal/transport/mtu.go) | [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221), [8899](https://www.rfc-editor.org/rfc/rfc8899) |
| [HTTP/3](http3) | Streaming bodies, trailers, priorities, opt-in push, GOAWAY and ORIGIN | [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114), [9218](https://www.rfc-editor.org/rfc/rfc9218), [9412](https://www.rfc-editor.org/rfc/rfc9412) |
| [QPACK](internal/qpack) | Static and dynamic tables, blocked stream limits and never-indexed fields | [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) |
| [CONNECT](http3/connect.go) and [HTTP datagrams](http3/datagram.go) | Standard and extended CONNECT, HTTP Datagrams and Capsules | [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220), [9297](https://www.rfc-editor.org/rfc/rfc9297) |

### Experimental extensions

These features target specific draft versions. The linked tests use LQUIC on both ends. Check the peer's draft version and negotiated capabilities before relying on them.

| Extension | What to try | Tests |
| --- | --- | --- |
| [Multipath QUIC](multipath) · draft-21 | Configure `Multipath` on both endpoints. Use `cl.AddPath(ctx, local)` to validate a path, then inspect `conn.Paths()`. Choose `RoundRobin`, `LowLatency` or `MinRTT`. | [Striping and fallback](client/multipath_test.go), [closing the primary path](client/primary_path_test.go) |
| [QUIC-LB](routingcid) · draft-22 | Set `ConnectionIDGenerator` to issue routable IDs. Use `conn.RotateConnectionID()` to change the destination ID. | [Routing](examples/quic-lb) |
| [Reliable stream reset](internal/transport/reliable_reset.go) · draft-11 | Negotiate `RESET_STREAM_AT` to preserve a prefix when canceling a write. | [Partial delivery](internal/transport/reliable_reset_test.go) |
| [WebTransport over HTTP/3](webtransport) · drafts 16 and 17 | Negotiate DATAGRAM and reliable stream reset. Use `CheckOrigin` for origin checks and authorize sessions in the handler. | [Sessions and flow control](http3/webtransport_test.go) |
| [Media over QUIC](moqt/README.md) · draft-22 | Negotiate `moqt-22` over WebTransport for publish/subscribe, object datagrams, subgroup streams, FETCH and an in-memory relay. | [End-to-end sessions](moqt/native_test.go) |

## Interoperability

Run these checks from the repository root. The [benchmark module](benchmarks/go.mod) requires Go 1.27.5 or later. It pins [quic-go](https://github.com/quic-go/quic-go) v0.66.0 as an independent peer. The [cross-test](benchmarks/interop_test.go) swaps client and server roles, pins v1 or v2 and runs each pair with and without trailers.

```sh
(cd benchmarks && go test -mod=readonly -count=1 -v -run '^TestCrossHTTP3$' .)
```

| Peer | Coverage | How to run |
| --- | --- | --- |
| [aioquic](https://github.com/aiortc/aioquic) | QUIC v2 streams, DATAGRAM, Retry and HTTP/3 over v1 and v2 | Install OpenSSL and `aioquic==1.9.3`, then run [`python3 scripts/test-aioquic.py`](scripts/test-aioquic.py). |
| [XQUIC](https://github.com/alibaba/xquic) | QUIC v1 streams, HTTP/3, DATAGRAM, resumption and 0-RTT | [`bash scripts/test-xquic.sh`](scripts/test-xquic.sh) builds pinned peers with Git, CMake and a C/C++ toolchain. Point `XQUIC_BIN` at existing test binaries to skip the build. |
| Chrome or Chromium | HTTP/3 on loopback without TCP fallback | Set `LQUIC_CHROME` to the executable and run [`go test -count=1 -run '^TestChromeHTTP3$' ./http3`](http3/chrome_test.go). |

The [LQUIC client configuration for XQUIC tests](xquic_interop_test.go) includes a P-256 key share for the sample server. The library uses Go's default TLS groups.

## Development

**v1.0.0 is the next milestone after v0.4.0.** The [two-host Linux drills](experiments/canary/README.md) cover goproxy module downloads and go-containerregistry image pulls, including monitoring and rollback. The standard throughput target is a 5% lead over quic-go. On the designated 1.61 Gbit/s link, the [fixed-link profile](docs/release-validation.md#two-host-capacity-profiles) requires a verified goodput lower bound of 1,513.4 Mbit/s, a paired throughput median ratio of at least 1 and a lower bound of at least 0.99. Each application must reduce P50 and P99 by at least 5%. At equal load, both machines must use less process CPU per job and have lower host CPU utilization. Each peak RSS ratio must have an upper 95% confidence bound of at most 1.010 after rounding half up to three decimal places. The [release checks](docs/release-validation.md) use 95% intervals and require independent security review.

- Set `server.Config.PacketWorkers` to run multiple packet schedulers on a single UDP port. Zero and one select the default single worker. Watch `srv.WorkerQueueDrops()` for full queues in multi-worker mode. See [scale tests](experiments/scale/README.md).
- See [measured controller recommendations](docs/controller-selection.md) and the [Linux test profiles](experiments/network/PROFILES.md). Set `QUICConfig.CongestionControl` on the sender. The default `newreno` halves the window on loss. The optional `reno` retains 70% before applying the minimum window.
- Use [network tests](experiments/network/README.md) for loss, delay, congestion control and interoperability. Expose [aggregate metrics](metrics/README.md) only on a private diagnostics endpoint.

[Controller qualification](experiments/network/README.md#controller-qualification) compares NewReno, Reno and CUBIC on a direct link, BBRv1 and BBRv2 under sustained random loss, and auto on both. Each assigned comparison must have a paired 95% goodput ratio lower bound above 1.00 against quic-go. The full report also includes results outside those assignments.

[CI](.github/workflows/native.yml) runs the native tests on Linux, macOS and Windows with Go 1.27.x and also checks Go 1.26.x on Linux.

```sh
go mod verify
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./...
(cd benchmarks && go test -mod=readonly -count=1 ./...)
```

For CPU and allocation measurements, start with the packet protection and transport benchmarks. The [comparison harness](benchmarks/README.md) (in Chinese) also covers HTTP/3, streams, sustained transfers and mixed traffic.

```sh
go test -run '^$' -bench . -benchmem ./internal/packetprotection ./internal/transport
```

Include the Go version, OS, architecture, concurrency, packet size settings and run duration with results. Distinguish loopback measurements from tests between hosts.

## Contributing

[Open an issue](https://github.com/luzhuzai/LQUIC/issues) with steps to reproduce a bug and the expected and observed behavior. Include a regression test with fixes. For protocol changes, identify the relevant specification and peers tested.

**Report suspected vulnerabilities privately** using the [security policy](SECURITY.md).

## License

LQUIC is available under the [MIT License](LICENSE).
