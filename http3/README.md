# Native HTTP/3 and WebTransport

`github.com/luzhuzai/LQUIC/http3` runs [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114.html) over the repository's native QUIC endpoints. Configure the server with a certificate and use a client TLS configuration that trusts it. Both endpoints negotiate ALPN `h3`.

Try the [HTTP/3 quickstart](../examples/http3-quickstart/) from the root of `main` with `go run ./examples/http3-quickstart`. It makes one verified request over loopback and closes both endpoints. The example was added after v1.0.0.

```go
srv := http3.NewServer(handler, serverTLS, nil)
if err := srv.ListenAndServe(":443"); err != nil && err != http.ErrServerClosed {
    log.Fatal(err)
}
```

```go
tr := http3.NewTransport(clientTLS, nil)
defer tr.Close()
client := &http.Client{Transport: tr}
resp, err := client.Get("https://example.org/")
if err != nil {
    return err
}
defer resp.Body.Close()
_, err = io.Copy(destination, resp.Body)
return err
```

## HTTP exchanges

One transport can serve many requests concurrently. Use a context with a deadline, close every response body and read to EOF before inspecting trailers. Closing a response early may interrupt an upload. A server that sends a response before it has consumed the request can stop the upload independently. The response remains readable.

Short requests can submit HEADERS, DATA and FIN in one stream write. This applies to empty requests and matching fixed-length bodies created by `http.NewRequest` from a `bytes.Buffer`, `bytes.Reader` or `strings.Reader`. The body limit is 1 KiB and the combined QPACK block and body limit is 1,400 bytes. If the stream accepts only part of the message, a separate uploader sends the remaining bytes while the client reads the response. Stream credit and packet size still determine how many packets are sent. The transport sends headers before reading a potentially blocking body. CONNECT, Expect and trailers use the streaming path.

For an implicit 200 response whose first write fills the declared Content-Length within those limits, the server can hold the encoded bytes until the handler returns to include FIN. Late `http.TrailerPrefix` fields still precede FIN. Use `Flush` to send immediately while the handler continues. Explicit `WriteHeader`, incomplete and unknown-length writes continue to stream.

- Request and response bodies stream in DATA frames. Handlers can use `http.Flusher` and `http.NewResponseController(w)` for full duplex, flush errors and per-stream deadlines. The request includes TLS state, `RemoteAddr` and `http.LocalAddrContextKey`. Endpoints enforce pseudo-field ordering, authority, status, length and trailer rules.
- `httptrace.ClientTrace` receives informational responses, up to 32 per exchange. The server sends 100 Continue on the first body read when appropriate. Sending a final response first suppresses the 100. Unknown expectations receive 417. `Transport.ExpectContinueTimeout` defaults to one second. A negative duration disables the wait.
- Regular 1-RTT requests can use default settings while the peer SETTINGS frame is in flight. Extended CONNECT waits for negotiation. `Transport.ResponseHeaderTimeout` starts after the upload completes, or immediately after CONNECT headers. Zero disables it. A request context can also bound dialing, upload and response reads.
- `Transport.MaxIdleConns` defaults to 100 across origins and `IdleConnTimeout` to 90 seconds. Negative values disable retention and the idle timer respectively. The QUIC idle timeout still applies. `CloseIdleConnections` preserves active exchanges. Call `tr.ConnectionStats("example.org:443")` for an existing connection's counters and RTT.
- Set `Server.Origins` to advertise additional HTTPS origins under [RFC 9412](https://www.rfc-editor.org/rfc/rfc9412.html). An empty non-nil slice sends an empty ORIGIN. `tr.Origins(authority)` returns an informational snapshot. Pooling stays per origin and TLS checks remain in force. A 421 response retires that connection from reuse.
- `Server.Shutdown(ctx)` and `Transport.Shutdown(ctx)` stop admission, signal GOAWAY and drain existing work. A deadline leaves the option to call Shutdown again or use Close to stop immediately. Use `errors.Is(err, http3.ErrRequestRejected)` for explicitly unprocessed requests. The transport never retries on its own. Retrying an upload requires a fresh body.
- `RequestWasEarlyData` and `RejectEarlyData` support replay policies for accepted 0-RTT streams on a custom endpoint. Regular client calls wait for the handshake. The default HTTP/3 server does not accept 0-RTT.

### Request limits and priority

Configure the server before serving. Zero `SettingsTimeout` and `ReadHeaderTimeout` each select 10 seconds, negative values disable them. `ReadBodyTimeout` and `WriteTimeout` start at dispatch and default to disabled. Set suitable deadlines for ordinary requests and refresh them for streaming handlers.

```go
srv.MaxConcurrentRequests = 256
srv.ReadHeaderTimeout = 5 * time.Second
srv.ReadBodyTimeout = 30 * time.Second
srv.WriteTimeout = 30 * time.Second
```

`Server.Stats()` reports connections, active and peak request counts, admissions and rejections. A zero concurrency limit relies on per-connection QUIC stream credit. Pushes and WebTransport data streams do not consume separate request slots.

Use `SetRequestPriority(req.Header, urgency, incremental)` for the initial [RFC 9218](https://www.rfc-editor.org/rfc/rfc9218.html) priority. Use `req, update := http3.WithPriorityUpdates(req)` before dispatch and `update(http3.Priority{Urgency: 1})` during that exchange. Use the returned request once. A PRIORITY_UPDATE that arrives before HEADERS takes precedence over the older header.

Set `Transport.OnPush` to accept up to 32 same-origin GET or HEAD promises per connection. Handlers can call `w.(http.Pusher).Push("/style.css", nil)` after the peer grants push credit. Read the pushed response in the callback and use `UpdatePushPriority(req, priority)` there. The transport closes the body when the callback returns. Pairing the promise and stream, and then waiting for response headers, each have a five-second timeout unless a positive `ResponseHeaderTimeout` overrides it.

## QPACK

Each connection opens a control stream and dedicated encoder and decoder streams. The peer must grant at least three unidirectional streams. The native [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html) implementation in `internal/qpack` handles static and dynamic references, post-base indexing, insertion, duplication, eviction, blocked sections, acknowledgments and cancellation. It uses the `golang.org/x/net/http2/hpack` Huffman primitives. Authorization, proxy authorization, cookie and set-cookie fields are encoded as never-indexed literals.

| Local setting | Value |
| --- | ---: |
| QPACK maximum dynamic table capacity | 4096 bytes |
| QPACK blocked streams | 16 |
| Maximum field section size | 1 MiB |

Start with `q := http3.DefaultQPACKConfig()`, change the fields you need and assign `&q` to `Server.QPACK` or `Transport.QPACK`. An explicit zero `MaxTableCapacity` disables dynamic compression. Zero `MaxBlockedStreams` prohibits blocking. `MaxFieldSectionSize` counts decompressed bytes plus 32 bytes per field. Zero selects 1 MiB. The encoder respects smaller peer limits and falls back to literals when there is insufficient instruction credit. Blocked sections and writes on critical streams default to ten seconds.

Add field names through `QPACKConfig.NeverIndex` or `WithNeverIndex(req, names...)`. Check propagated names with `NeverIndexFields(req)`. For a proxy, preserve the request context and call `ForwardNeverIndex(w, resp)` before replacing the upstream response body or sending downstream headers. The encoder always protects trailers and additionally protects common credentials and query-bearing paths, Referer and Location values. The N bit does not redact values from application logs.

## CONNECT tunnels

Set `Server.ConnectHandler` to opt in to standard CONNECT and [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220.html) extended CONNECT. An unset handler returns HTTP 501. The handler controls target authorization, protocol selection and onward I/O. The server does not open a TCP connection automatically. The handler sends a successful status and reads and writes DATA through the request body and response writer.

On the client, use `RoundTrip` with a CONNECT request to the HTTP/3 server. For standard CONNECT set `req.Host` to the target host and port, for example `target.example:443`. For extended CONNECT, call `req, err = http3.WithConnectProtocol(req, "example")` and use the request URL to identify the resource. The handler reads the protocol using `http3.ConnectProtocol(req)`. An `io.Pipe` request body keeps the upload half open while the application reads the response.

### HTTP Datagrams and the Capsule Protocol

[RFC 9297](https://www.rfc-editor.org/rfc/rfc9297.html) allows an extended CONNECT protocol to define datagram semantics. Use only protocols that explicitly support them. The two delivery options are independent.

- For unreliable datagrams, enable `QUICConfig.EnableDatagrams` on both endpoints, set `Server.DatagramProtocols` to an allowlist of tokens and configure `ConnectHandler`. Call `WithConnectProtocol` followed by `req, d, err := http3.WithDatagrams(req)` before RoundTrip. The server obtains its handle with `d, ok := http3.RequestDatagrams(r)`. After a successful response use `d.Send(payload)` and `d.Receive(ctx)` with the HTTP send side still open. LQUIC adds the quarter stream ID. Early messages and messages beyond the 64-entry receive queue can be dropped.
- For a protocol using reliable DATAGRAM Capsules, set `Capsule-Protocol` to `?1` on the request and successful response. Check the flag with `CapsuleProtocol(header)`. Use `WriteDatagramCapsule(w, payload)` on the HTTP body writer and `ReadDatagramCapsule(body, dst)` on the reader. The latter skips other capsule types and consumes oversized datagrams before returning `io.ErrShortBuffer`. These helpers support tunnels that recognize only DATAGRAM capsules. The protocol and application choose the delivery option. There is no automatic conversion.

## WebTransport

This experimental mapping follows [draft 17](https://www.ietf.org/archive/id/draft-ietf-webtrans-http3-17.html) and advertises the compatible [draft 16](https://www.ietf.org/archive/id/draft-ietf-webtrans-http3-16.html) setting. Both peers must support QUIC DATAGRAM and [reliable stream reset](https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-11.html). Enable datagrams on both HTTP/3 endpoints. The HTTP/3 dialer and listener enable reliable reset on their own configuration copies. An existing QUIC endpoint passed to `Serve` must have both `EnableDatagrams` and `EnableReliableStreamReset` set before it starts.

```go
cfg := &lquic.QUICConfig{EnableDatagrams: true}
handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
    session, ok := webtransport.SessionFromContext(r.Context())
    if !ok || r.URL.Path != "/echo" {
        http.NotFound(w, r)
        return
    }
    w.WriteHeader(http.StatusOK)
    for {
        payload, err := session.ReceiveDatagram(r.Context())
        if err != nil {
            return
        }
        if err = session.SendDatagram(payload); err != nil {
            return
        }
    }
})
srv := http3.NewServer(handler, serverTLS, cfg)
```

```go
tr := http3.NewTransport(clientTLS, &lquic.QUICConfig{EnableDatagrams: true})
defer tr.Close()
req, err := http.NewRequest(http.MethodConnect, "https://example.org/echo", nil)
if err != nil {
    return err
}
session, _, err := tr.DialWebTransport(ctx, req)
if err != nil {
    return err
}
defer session.Close()
if err := session.SendDatagram([]byte("ping")); err != nil {
    return err
}
reply, err := session.ReceiveDatagram(ctx)
```

WebTransport uses `:protocol = webtransport-h3` and a 2xx response. It is dispatched to `Server.Handler` independently of `ConnectHandler`. Send the status before waiting for data. Use the session for data after acceptance. Returning from the handler ends the session. The client does not follow redirects.

- The default Origin policy allows an absent header for non-browser clients and otherwise requires the same HTTPS origin. A failed check returns HTTP 403. Use `Server.CheckOrigin` to enforce an explicit allowlist. Duplicate Origin fields are rejected.
- Offer application protocols as a Structured Fields string list in `WT-Available-Protocols`. The handler can return one offered string in `WT-Protocol`. Set `Transport.RequireWebTransportProtocol` to require a match.
- Each endpoint can open and accept both stream directions. `CancelWriteAt(code, n)` protects the preamble plus the first `n` application bytes. `CancelRead`, `CancelWrite`, `ResetCode` and `StopCode` use 32-bit application errors.
- HTTP Datagrams carry the quarter stream ID and the unmodified application payload. Standalone session adapters can explicitly opt into a custom context prefix with `webtransport.Config.UseDatagramContexts`.
- `Server.WebTransportLimits` and `Transport.WebTransportLimits` configure initial per-session credit. Defaults are 1 MiB and 100 streams of each direction. Explicit zero fields grant zero initial credit. If either peer advertises all zeros, only one simultaneous session is permitted. When enabled, flow control uses cumulative MAX_DATA and MAX_STREAMS capsules, returns credit on reads and stream retirement, and charges reset final sizes. Stream headers, CONNECT capsules and datagrams are excluded.
- `Drain` signals graceful shutdown and `Draining()` reports the signal. `ExportKeyingMaterial` derives session-bound TLS exporter bytes. `CloseWithError` sends a 32-bit code and at most 1024 bytes of UTF-8. `WaitClosed` reports the first local or remote close.

## Verification

Run `go test -race ./internal/qpack ./http3 ./webtransport` for the RFC examples and native endpoint tests. Run `bash scripts/test-xquic.sh` from the repository root for the separate official XQUIC peers, or set `XQUIC_BIN` to a prebuilt directory containing `test_client` and `test_server`. Those tests exercise QUIC and HTTP/3. WebTransport interoperability with external browsers or draft implementations requires separate verification.

For a headless browser check, set `LQUIC_CHROME` to the Chrome or Chromium executable and run `go test -run '^TestChromeHTTP3$' -count=1 -v ./http3`. The test uses a disposable profile, trusts one ephemeral certificate key for the run and forces QUIC on a loopback origin. It exercises a page and four script requests. Public certificate validation and Alt-Svc discovery need separate testing.

The [HTTP/3 validation record](../docs/http3_production.md) covers the aioquic v1/v2 runs, local impairment and load tests, and production checks.
