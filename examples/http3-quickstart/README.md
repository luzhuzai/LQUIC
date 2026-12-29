# HTTP/3 quickstart

Send one HTTPS request over QUIC on your own machine. The [server and client](main.go) run in one process and exit after the request. You need Go 1.26 or later and a checkout of `main` containing this directory. The v1.0.0 tag predates the example.

From the repository root, run

```sh
go run ./examples/http3-quickstart
```

The first run may download Go dependencies and compile them. The request itself uses only loopback. A successful run prints

```text
HTTP/3.0 200
Hello from LQUIC!
```

## How it works

1. [`demotls.LoopbackCertificate()`](../internal/demotls/cert.go) creates a temporary certificate and a private trust pool in memory. The client verifies the server without changing your system trust store.
2. The server binds UDP `127.0.0.1:0`. The OS chooses a free port, and the client uses the bound address for `GET /hello`.
3. The client checks the verified TLS chain, the negotiated `h3` protocol, the HTTP version, status and exact response body. A five-second deadline bounds the exchange. The program closes the response body, transport and server and waits for the serving goroutine to exit.

Run `go test ./examples/http3-quickstart` to check the output and the cancellation path. To try separate processes, see the [HTTP/3 guide](../../README.md#http3).

[简体中文快速开始](../../README.zh-CN.md#快速开始) · [Learn](https://luzhuzai.github.io/LQUIC/) · [Interactive Labs](https://luzhuzai.github.io/LQUIC/labs.html)
