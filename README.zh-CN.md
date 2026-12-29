# LQUIC

[English](README.md) · **简体中文** · [快速开始](#快速开始) · [HTTP/3 示例](examples/http3-quickstart/) · [Learn 学习课程](https://luzhuzai.github.io/LQUIC/) · [Interactive Labs 交互实验](https://luzhuzai.github.io/LQUIC/labs.html)

[![Native QUIC](https://github.com/luzhuzai/LQUIC/actions/workflows/native.yml/badge.svg?branch=main)](https://github.com/luzhuzai/LQUIC/actions/workflows/native.yml)
[![Go Reference](https://pkg.go.dev/badge/github.com/luzhuzai/LQUIC.svg)](https://pkg.go.dev/github.com/luzhuzai/LQUIC)
[![Go 1.26+](https://img.shields.io/badge/Go-1.26%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![Release v1.0.0](https://img.shields.io/badge/release-v1.0.0-136F63)](https://github.com/luzhuzai/LQUIC/releases/tag/v1.0.0)
[![MIT License](https://img.shields.io/badge/license-MIT-238636)](LICENSE)

**LQUIC 用纯 Go 实现 QUIC v1、QUIC v2 和 HTTP/3。** 你可以通过 HTTP/3 复用现有的 `http.Handler`，在同一条 QUIC 连接上收发可靠流与不可靠数据报，也可以用自己的 UDP 事件循环驱动协议栈。

```sh
go get github.com/luzhuzai/LQUIC@v1.0.0
```

**Linux 回环（loopback）· 重复字节载荷 · 每个场景 10 组配对测试**

在 1 KiB HTTP/3 回显测试中，LQUIC v1.0.0 满载时每秒完成 **32,040 次**回显，quic-go v0.66.0 为 **24,213 次**。每秒固定发起 9,000 个请求时，两者的 P99 延迟分别为 **686.5 µs 和 1,228 µs**。以上均为中位数。LQUIC 可以共享相同的流数据块，换用其他载荷或网络时结果可能不同。

[原始报告](https://github.com/luzhuzai/LQUIC/blob/v1.0.0/README.zh-CN.md#与-quic-go-的性能对比) · [实测数据](docs/performance/v1.0.0/metrics.json) · [复现实验](#复现性能实验)

[![满载吞吐、同载 P50 和 P99 相对 quic-go 的变化及 95% 置信区间](docs/performance/v1.0.0/throughput-latency.svg)](#与-quic-go-的性能对比)

[快速开始](#快速开始) · [HTTP/3](#http3) · [原生 QUIC](#原生-quic) · [配置与观测](#配置与观测) · [协议支持](#协议支持) · [互操作测试](#互操作测试) · [性能对比](#与-quic-go-的性能对比) · [安全策略](SECURITY.md#报告安全问题)

## 快速开始

[主模块](go.mod) 要求 Go 1.26.0 或更新版本，建议使用 Go 1.27.5。[HTTP/3 快速入门示例](examples/http3-quickstart/) 在 v1.0.0 发布后新增。运行示例请使用 `main` 分支，安装库请使用上方固定版本的 `go get` 命令。

```sh
git clone --branch main https://github.com/luzhuzai/LQUIC.git
cd LQUIC
go run ./examples/http3-quickstart
```

服务端在 `127.0.0.1` 上绑定随机 UDP 端口。同一进程内的客户端验证临时证书，请求 `/hello` 并检查响应。两端随后自动关闭。

```text
HTTP/3.0 200
Hello from LQUIC!
```

### 更多回环示例

运行 `go run ./examples/quic-lb`，检查 Retry 和 Initial 的连接 ID 是否指向同一台服务器。[QUIC-LB 示例](examples/quic-lb/server.go) 随后会在保持连接的情况下轮换 5 次连接 ID。成功时最后一行包含 `verified six stream echoes on one connection`。

还可以在仓库根目录运行下面两个本地测试。第一个通过 QUIC v2 收发数据报和可靠流。第二个在上传结束前返回首段 HTTP/3 响应，并检查请求和响应的尾部字段。

```sh
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
go test -count=1 -v -run '^TestStreamingDuplexAndTrailers$' ./http3
```

### 在其他 Go 模块中使用 LQUIC

模块路径为 `github.com/luzhuzai/LQUIC`，根包名为 `lquic`。从仓库根目录开始，在同级目录创建 HTTP/3 示例项目。

```sh
cd ..
mkdir lquic-demo
cd lquic-demo
go mod init example.com/lquic-demo
go get github.com/luzhuzai/LQUIC@v1.0.0
mkdir server client
```

如需使用本地源码，在 `go get` 前执行 `go mod edit -replace=github.com/luzhuzai/LQUIC=../LQUIC`。添加导入语句后执行 `go mod tidy`。

## HTTP/3

导入 `"github.com/luzhuzai/LQUIC/http3"` 后，服务端将 `http.Handler` 传给 `http3.NewServer`，客户端将 `http3.NewTransport` 返回的 `http.RoundTripper` 交给 `http.Client`。两个构造函数都会设置 ALPN `h3`。客户端通过 UDP 发送 HTTPS 请求，不会回退到 TCP。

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
<summary><strong>在本机运行完整的 HTTP/3 服务端与客户端</strong></summary>

在 `lquic-demo` 目录中，用支持 `-addext` 的 OpenSSL 生成一天有效的测试证书。私钥 `key.pem` 仅供本机测试，请勿提交到版本库。

```sh
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1" \
  -keyout key.pem -out cert.pem
```

**服务端** · 将以下代码保存为 `server/main.go`，监听 UDP `127.0.0.1:4433`。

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

**客户端** · 将以下代码保存为 `client/main.go`。客户端只信任上面生成的证书。访问使用系统信任链的服务时，可以直接调用 `http3.NewTransport(nil, nil)`。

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

在 `lquic-demo` 目录中先执行 `go mod tidy`，再执行 `go run ./server`。打开另一个终端，在同一目录运行 `go run ./client`。预期输出如下。

```text
HTTP/3.0 200
Hello from LQUIC
```

使用 Ctrl+C 停止服务端。

</details>

复用同一个 `Transport` 可以让多次请求共享连接池。每次请求结束后都要关闭响应体。服务端和客户端传输层均提供 `Shutdown(ctx)`，可以在限时内等待在途请求完成。服务端可通过 `ConnectHandler` 处理 CONNECT 隧道，客户端可通过 `OnPush` 接收服务端推送。

[HTTP/3 使用指南](http3/README.md) 介绍了[请求限制与优先级](http3/README.md#request-limits-and-priority)、[QPACK](http3/README.md#qpack)、[CONNECT 隧道](http3/README.md#connect-tunnels) 和 [WebTransport](http3/README.md#webtransport)。[流式传输测试](http3/streaming_test.go) 展示了全双工正文、服务端推送和共享连接上的请求取消。

## 原生 QUIC

如果应用已经定义了自己的消息格式，直接使用 [client](client) 和 [server](server) 即可。双方需配置相同的 ALPN，默认值为 `lquic`。完整的双进程示例见 [QUIC v2 与 DATAGRAM](examples/extensions/README.md)。

| 步骤 | 客户端 | 服务端 |
| --- | --- | --- |
| 创建端点 | `client.New(client.Config{RemoteAddr: addr, TLSConfig: tlsCfg})` | `server.New(server.Config{Addr: addr, TLSConfig: tlsCfg})` |
| 完成握手 | `cl.ConnectContext(ctx)` 后用 `cl.Conn()` 取得连接 | `srv.Start()` 后调用 `srv.Accept(ctx)`，再用 `lquic.AwaitHandshake(ctx, conn)` 等待握手 |
| 交换数据 | `conn.OpenStreamSync(ctx)` 打开双向流 | `conn.AcceptStream(ctx)` 接收双向流 |
| 结束 | 读完响应后可复用连接，全部请求完成后调用 `cl.Close()` | `srv.Shutdown(ctx)` 等待已提交的流数据获得确认，`srv.Close()` 立即关闭 |

**流和数据报可以共用同一条连接。** 文件和请求正文适合使用可靠流。允许丢失的实时状态可使用 DATAGRAM，双方在连接前调用 `lquic.EnableDatagrams(q)`，握手后用 `conn.DatagramsEnabled()` 确认，再调用 `SendDatagram` 和 `ReceiveDatagram(ctx)`。超长消息会返回错误，接收队列满时可能丢弃消息。

<details>
<summary><strong>在双向流上发送消息并校验回显</strong></summary>

示例假定服务端读取到 EOF 后原样回写并关闭发送方向。`st.Close()` 只结束本端发送，仍可继续读取响应。`OpenStreamSync(ctx)` 的上下文只约束开流过程。通过 `SetReadDeadline`、`SetWriteDeadline` 或 `SetDeadline` 可限制流的读写时间。超时错误匹配 `os.ErrDeadlineExceeded`，时间零值可清除截止时间。部分写入后只重试未发送的字节。下面的独立客户端在超时时关闭连接以中断后续 I/O。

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

如果最后一段数据已经就绪，可以用一次 `st.WriteFinal(body)` 写入并结束发送。它和 `Write` 遵守相同的流控与写截止时间，只有全部字节被接受时才提交 FIN。成功后无需再调用 `Close`。

在共享连接上取消单条流时，使用 `st.CancelRead(code)`、`st.CancelWrite(code)`。可用 `ResetCode()` 和 `StopCode()` 查询对端的应用错误码。

</details>

### 自行驱动收发循环

已有 UDP 事件循环的应用可以用 [`lquic.NewConnection`](connection.go) 创建连接。调用方负责配置角色、TLS、连接 ID、传输参数以及定时器。

1. 调用一次 `Start(ctx)`，使用 `DrainDatagrams()` 取出并发送待发报文。
2. 将收到的 UDP 负载交给 `HandleDatagram`。根据 `NextDeadline()` 安排定时器，到期调用 `OnTimer(now)`。若截止时间为零值，则暂时无需设置定时器。
3. 每次处理输入、应用写入或定时事件后，继续发送待发报文并更新定时器。流读写阻塞时也要保持循环运行。

需要地址迁移、多路径或 ECN 信息时，使用 `HandleDatagramFrom` 和 `DrainPathDatagrams`。查看[使用公开接口完成握手与数据传输的内存测试](connection_test.go)。

## 配置与观测

通过 `import lquic "github.com/luzhuzai/LQUIC"` 导入根包。原生端点和 HTTP/3 共用 [`lquic.QUICConfig`](lquic.go)。可用 `q.Validate()` 在开启套接字前检查配置。托管端点遇到无效参数时返回匹配 `lquic.ErrInvalidConfig` 的错误。下表是托管端点的默认值。显式设置零流额度时，使用底层 `ConnConfig.TransportParameters`。

| 参数 | 默认值 | 调整方式 |
| --- | --- | --- |
| QUIC 版本 | 优先 v1，支持 v2 | `lquic.ConfigureVersions(q, lquic.QUICVersion2, lquic.QUICVersion1)` 调整顺序，只传一个版本可锁定 |
| 拥塞控制 | `newreno` | `CongestionControl` 可选 `reno`、`cubic`、`bbr`、`bbr2`，或用实验性 [`auto`](docs/controller-selection.zh-CN.md#网络条件未知或变化时) 在 NewReno 与 BBRv1 间自动切换 |
| 初始接收额度 | 连接 16 MiB，每流 1 MiB | `InitialMaxData`、`InitialMaxStreamData*` |
| 接收缓冲上限 | 连接 32 MiB，每流 1 MiB | `MaxBufferedBytes`、`MaxStreamBufferedBytes`。启用 `AutoTuneReceiveWindow` 后，接收窗口可在缓冲上限内增长 |
| 对端可开流数 | 双向、单向各 100 | `InitialMaxStreamsBidi`、`InitialMaxStreamsUni` |
| 服务端连接上限 | 1000 | `server.Config.MaxConnections` |
| 超时 | 空闲 30 秒，客户端建连 10 秒 | `MaxIdleTimeout`、`client.Config.ConnectTimeout`。调用 `ConnectContext(ctx)` 时优先采用 `ctx` 已设置的截止时间 |
| UDP 发送负载 | 初始上限 1200 字节 | 保持 `MaxDatagramSize` 为零，支持探测的单路径连接即可按实际链路增大包长。应用数据报还需扣除协议开销 |

### 超时、保活与跟踪

`HandshakeTimeout` 限制两端的握手时间。`KeepAlivePeriod` 使已确认且空闲的连接发送 PING，待对端再次活动后才安排下一次保活。两项默认均为零，表示关闭。非零值至少为 1 毫秒。有效保活周期最多为协商空闲超时的一半，最短 1 毫秒。

声明 `var attempt *client.ConnectError`，用 `errors.As(err, &attempt)` 判断失败发生在解析、拨号还是握手阶段。`errors.Is(err, lquic.ErrHandshakeTimeout)` 可识别握手超时。DNS 和 UDP 建连也响应调用方的取消请求。

从 [qlog 包](qlog) 调用 `rec, err := qlog.New(w, 4096)`，传入专用的 `io.Writer`。检查错误后，在创建端点前设置 `q.QLog = rec`。端点退出后先检查 `rec.Close()` 的返回值，再关闭输出文件。`rec.Dropped()` 包含队列已满或写入失败导致的事件丢失。客户端和服务端分别使用独立记录器。跟踪记录不含应用内容或密钥，但包含时序和大小信息，需限制访问。

设置 `q.Logger` 可在 Debug 级别记录建连失败，在 Error 级别记录 HTTP/3 处理器 panic。日志处理器应快速返回。`conn.Stats().KeepAliveProbes` 和 `conn.Stats().DatagramsDropped` 分别统计入队的保活探测和因接收队列已满丢弃的数据报。

### 调优与诊断

- **流调度**　`lquic.SetStreamPriority(st, urgency, incremental)` 接受 0 到 7 的紧急度，0 最高。同级增量流轮转发送。
- **连接迁移与路由**　使用 `cl.Migrate(ctx, nil)` 切换本地端口，`cl.MigrateToPreferredAddress(ctx)` 切换到服务端首选地址，`conn.RotateConnectionID()` 轮换连接 ID。服务端可以通过 `ConnectionIDGenerator` 接入 [routingcid](routingcid)，通过 `RequireAddressValidation` 开启 Retry。参见[地址验证与连接 ID 测试](client/cid_integration_test.go)。
- **HTTP/3 限制**　`MaxConcurrentRequests` 限制跨连接的在途请求数，`ReadHeaderTimeout` 限制接收请求头的时间。用 `http3.DefaultQPACKConfig()` 取得默认配置，再修改动态表容量或 `NeverIndex` 字段。
- **逐请求追踪**　可选的 `QUICConfig.StreamTrace` 记录流创建、数据入队、UDP 写成功、接收 STREAM 帧、HTTP/3 处理完成和 pacing 阻塞。回调可能并发执行或持有协议锁，须快速返回，避免调用连接或流方法。[独立延迟实验](experiments/latency/README.md) 带有高精度定时、T0 至 T9 分段统计与逐请求 CSV。正式验收继续使用[原有基准](benchmarks/README.md)。
- **观测**　[`conn.Stats()`](internal/transport/stats.go) 提供 RTT、拥塞窗口、收发字节、判丢包数、PTO 和 MTU 探测统计。`EnablePerformanceStats` 可增加队列计数和等待时间直方图。用 `tr.ConnectionStats("127.0.0.1:4433")` 查询池中连接的状态，用 [`srv.Stats()`](http3/shutdown.go) 查询 HTTP/3 在途请求数、峰值和拒绝次数。

### 会话恢复与 0-RTT

**0-RTT 数据可能被重放。** 仅提交能安全重复执行的操作。应用需负责跨节点去重。参见 [RFC 9001 第 9.2 节](https://www.rfc-editor.org/rfc/rfc9001.html#section-9.2) 和[会话恢复测试](zero_rtt_test.go)。

原生客户端可以跨实例共享 `client.NewSessionCache(64)`。开启 `Enable0RTT` 后，在建连前使用 `SubmitReplaySafeEarlyStream` 提交允许重放的数据，握手后从 `conn.EarlyStream(i)` 读取响应。没有可用票据或对端拒绝早期数据时，客户端会通过 1-RTT 发送。`conn.Used0RTT()` 表示早期数据是否被接受。仅恢复会话不代表使用了 0-RTT。

服务端需要开启 `Enable0RTT` 并通过 `EarlyDataPolicy` 显式批准会话。处理流数据前请检查 `st.WasEarlyData()`。

## 协议支持

Go 标准库 `crypto/tls.QUICConn` 负责 TLS 1.3 握手和密钥事件。LQUIC 实现报文编解码、包保护、连接状态机、流控、丢包恢复、拥塞控制和 HTTP/3。运行主库无需 C 绑定或其他 QUIC 引擎。

| 组件 | 实现范围 | 相关规范 |
| --- | --- | --- |
| [QUIC 传输](internal/transport) | v1/v2、版本协商、双向流与单向流、连接迁移、连接 ID 轮换 | [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000)、[9368](https://www.rfc-editor.org/rfc/rfc9368)、[9369](https://www.rfc-editor.org/rfc/rfc9369) |
| [TLS](internal/tlsquic) 与 [包保护](internal/packetprotection) | TLS 1.3、会话恢复、0-RTT、密钥更新 | [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001) |
| [丢包恢复](internal/recovery) 与 [拥塞控制](internal/congestion) | ACK、RTT、PTO、发送节奏控制，可选 NewReno、Reno、CUBIC、BBR、BBRv2 和自动模式 | [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002) |
| [QUIC 扩展](extensions.go) | DATAGRAM、[路径 MTU 探测](internal/transport/mtu.go) | [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221)、[8899](https://www.rfc-editor.org/rfc/rfc8899) |
| [HTTP/3](http3) | 连接池、全双工正文、尾部字段、服务端推送、动态优先级、GOAWAY、ORIGIN | [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114)、[9218](https://www.rfc-editor.org/rfc/rfc9218)、[9412](https://www.rfc-editor.org/rfc/rfc9412) |
| [QPACK](internal/qpack) | 静态表和动态表、阻塞流限制、敏感字段禁止索引 | [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204) |
| [CONNECT](http3/connect.go) 与 [HTTP 数据报](http3/datagram.go) | 标准及扩展 CONNECT、HTTP Datagrams、Capsule | [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220)、[9297](https://www.rfc-editor.org/rfc/rfc9297) |

### 实验性扩展

以下功能按指定草案实现，仓库包含 LQUIC 两端之间的测试。与其他实现对接时，请先核对草案版本和协商结果。

| 扩展 | 使用方式 | 测试 |
| --- | --- | --- |
| [Multipath QUIC](multipath) · draft-21 | 两端配置 `Multipath`，握手后调用 `cl.AddPath(ctx, local)` 验证新路径。可选 `RoundRobin`、`LowLatency` 和 `MinRTT`，用 `conn.Paths()` 观察各路径 | [并行传输与回退](client/multipath_test.go) · [主路径退出](client/primary_path_test.go) |
| [QUIC-LB](routingcid) · draft-22 | 通过 `ConnectionIDGenerator` 签发可路由的连接 ID，用 `conn.RotateConnectionID()` 轮换目标连接 ID | [连接 ID 路由](examples/quic-lb) |
| [可靠流重置](internal/transport/reliable_reset.go) · draft-11 | 协商 `RESET_STREAM_AT`，取消写入时仍可靠交付指定长度的流前缀 | [部分交付](internal/transport/reliable_reset_test.go) |
| [WebTransport](webtransport) · HTTP/3 draft-16/17 | 需要协商 DATAGRAM 和可靠流重置。服务端可用 `CheckOrigin` 定制来源策略，应用负责鉴权 | [会话、流控与来源检查](http3/webtransport_test.go) |
| [Media over QUIC](moqt/README.md) · draft-22 | 在 WebTransport 上协商 `moqt-22`，支持发布订阅、对象数据报、子组流、FETCH 和内存中继 | [端到端会话](moqt/native_test.go) |

## 互操作测试

以下命令从仓库根目录执行。独立的 [benchmarks 模块](benchmarks/go.mod) 要求 Go 1.27.5 或更新版本，使用 [quic-go](https://github.com/quic-go/quic-go) v0.66.0 作为外部对端。[交叉测试](benchmarks/interop_test.go) 让双方轮流充当客户端和服务端，分别固定 v1 和 v2，在有无尾部字段两种情况下共测试 8 种组合。

```sh
(cd benchmarks && go test -mod=readonly -count=1 -v -run '^TestCrossHTTP3$' .)
```

| 外部对端 | 覆盖场景 | 运行入口 |
| --- | --- | --- |
| [aioquic](https://github.com/aiortc/aioquic) | QUIC v2 流、DATAGRAM、Retry，以及基于 QUIC v1/v2 的 HTTP/3 并发请求与尾部字段 | 安装 OpenSSL 和 `aioquic==1.9.3` 后执行 [`python3 scripts/test-aioquic.py`](scripts/test-aioquic.py) |
| [XQUIC](https://github.com/alibaba/xquic) | QUIC v1 可靠流、HTTP/3、数据报、恢复与 0-RTT | [`bash scripts/test-xquic.sh`](scripts/test-xquic.sh) 默认使用 Git、CMake 和 C/C++ 工具链下载并构建固定版本的对端。设置 `XQUIC_BIN` 可复用已有测试程序所在的目录 |
| Chrome 或 Chromium | 强制浏览器通过 QUIC 访问本机 HTTP/3 服务 | 用 `LQUIC_CHROME` 指定可执行文件，再运行 [`go test -count=1 -run '^TestChromeHTTP3$' ./http3`](http3/chrome_test.go) |

[与 XQUIC 互通时](xquic_interop_test.go)，LQUIC 测试客户端为适配示例服务端显式提供 P-256 密钥份额。主库沿用 Go 的默认 TLS 组配置。

## 与 quic-go 的性能对比

在 Linux 回环测试中，LQUIC 满载每秒完成的回显次数提高了 **32% 至 69%**。同样每秒处理 9,000 个 1 KiB HTTP/3 请求时，P50 从 **241 降至 186.5 µs**，P99 从 **1,228 降至 686.5 µs**。64 KiB HTTP/3 请求的同载 P50 和 P99 分别降低了 17.84% 和 15.21%。内存表现随负载变化。

数据来自[同一轮 GitHub Actions 实验](https://github.com/luzhuzai/LQUIC/actions/runs/52123064825)。实测提交为 [`13e9644`](https://github.com/luzhuzai/LQUIC/commit/13e9644499d7fdecfd70b77e3cc970aaa9745f4f)，其传输层与 HTTP/3 实现和 v1.0.0 相同，对照版本为 **quic-go v0.66.0**。每次实验的两端使用同一套协议栈。五个场景分别在 Ubuntu 24.04 amd64 运行器上执行，使用 Go 1.27.5、单连接、16 个并发工作协程，客户端和服务端各自设置 `GOMAXPROCS=2`。回显内容由重复字节构成，LQUIC 可以共享相同的流数据块。压缩文件、内容多样的请求及真实网络可能产生不同结果。

### 吞吐与延迟

吞吐统计满载时每秒完成并校验的回显次数，越高越好。同载延迟从计划发起时刻计算至完整响应校验结束，包含排队时间，越低越好。

| 场景 | 指标 | LQUIC | quic-go | 配对变化 | 95% 置信区间 |
| --- | --- | ---: | ---: | ---: | ---: |
| HTTP/3 · 1 KiB | 次/秒 | 32,040 | 24,213 | +32.28% | +30.84% 至 +33.92% |
| HTTP/3 · 64 KiB | 次/秒 | 2,927 | 1,920 | +52.57% | +51.81% 至 +53.81% |
| 原生 QUIC 流 · 64 KiB | 次/秒 | 6,251 | 3,699 | +68.85% | +68.27% 至 +69.24% |
| HTTP/3 · 1 KiB · 9,000 次/秒 | P50 µs | 186.5 | 241 | −22.24% | −23.14% 至 −21.67% |
| HTTP/3 · 1 KiB · 9,000 次/秒 | P99 µs | 686.5 | 1,228 | −44.94% | −45.59% 至 −43.81% |
| HTTP/3 · 64 KiB · 480 次/秒 | P50 µs | 884 | 1,073 | −17.84% | −18.54% 至 −17.32% |
| HTTP/3 · 64 KiB · 480 次/秒 | P99 µs | 1,518 | 1,788 | −15.21% | −16.00% 至 −14.72% |

### CPU 与峰值内存

CPU 为每次成功回显消耗的两端进程 CPU 时间之和。RSS 为两个进程**各自峰值的和**，覆盖启动与预热。两个峰值可能出现在不同时刻。表内以斜线分隔的数据依次为 LQUIC 和 quic-go。

| 场景 | CPU µs/次 | CPU 变化 | 峰值 RSS MiB | RSS 变化 |
| --- | ---: | ---: | ---: | ---: |
| HTTP/3 · 1 KiB · 满载 | 87.1 / 111.6 | −22.02% | 39.59 / 40.33 | −1.70% |
| HTTP/3 · 64 KiB · 满载 | 1,011.6 / 1,604.1 | −37.01% | 42.78 / 46.88 | −8.42% |
| 原生 QUIC 流 · 64 KiB · 满载 | 450.7 / 759.0 | −40.69% | 42.61 / 42.28 | +0.37% |
| HTTP/3 · 1 KiB · 9,000 次/秒 | 215.4 / 256.9 | −16.11% | 38.57 / 39.06 | −1.67% |
| HTTP/3 · 64 KiB · 480 次/秒 | 877.9 / 1,393.3 | −37.68% | 37.90 / 38.10 | −0.25% |

原生 QUIC 满载两端合计 RSS 的配对中位变化为 +0.37%，95% 区间为 −2.48% 至 +2.55%。64 KiB HTTP/3 同载时，服务端 RSS 增加了 1.24%，客户端降低了 1.72%。下图分别展示两个端点及合计值，便于估算单端的内存需求。

![五个场景的客户端、服务端及合计峰值 RSS 相对变化和区间](docs/performance/v1.0.0/peak-rss.svg)

### 万连接与业务负载

[万连接实验](experiments/scale/README.md)分别为每套协议栈启动一个进程，设置 `GOMAXPROCS=4`，LQUIC 使用 4 个包处理工作协程。两端均用 16 个工作协程收发 64 字节消息。保持 10,000 条连接时，每秒回显 **26,132 次对 17,748 次**，吞吐提高 47.02%。P50 降低 30.77%，P99 降低 29.69%，每次回显的 CPU 耗时降低 32.40%，进程峰值 RSS 降低 22.26%。

独立的 [Linux 业务回环实验](https://github.com/luzhuzai/LQUIC/actions/runs/52123308697)在两个项目、两套协议栈上合计完成 12,800 个测量期任务。每个项目交替下载小文件与大文件，每秒 10 个任务。每轮预热 4 秒、测量 32 秒。CPU 包含启动与退出的开销，按包含预热的 360 个任务分摊。

| 项目 | 混合 P50（95% 区间） | 混合 P99 | CPU/任务 | 合计峰值 RSS |
| --- | ---: | ---: | ---: | ---: |
| goproxy | −10.45%（−28.83% 至 +9.79%） | −21.08% | −32.41% | −3.25% |
| go-containerregistry | −9.01%（−15.57% 至 +1.37%） | −23.70% | −30.24% | −5.08% |

两个项目的混合 P50 区间都包含零。每轮恰有 160 个小任务和 160 个大任务，两类耗时完全分离时，混合 P50 就是最慢的小任务。解读混合 P50 时需考虑这种波动。跨主机容量应通过[双机实验](experiments/canary/README.md)单独测量。

### 复现性能实验

在空闲的 Linux amd64 主机上准备 Go 1.27.5、Python 3.9 或更高版本、Git、Bash、UDP 回环和至少 4 个可用 CPU。文件描述符上限应能提高到 16,384，临时 UDP 端口至少 10,001 个。串行运行建议预留约 3 小时。请使用干净的 Git 工作树，输出目录应位于仓库之外且尚不存在。

```sh
git clone --branch v1.0.0 https://github.com/luzhuzai/LQUIC.git LQUIC-v1
cd LQUIC-v1
./scripts/reproduce-v1.sh /tmp/lquic-v1-results
```

[复现脚本](scripts/reproduce-v1.sh)依次执行[五个常规场景](.github/workflows/performance.yml)与[万连接实验](.github/workflows/scale-paired.yml)。每个场景随机安排 10 对测试的先后顺序，种子为 9369。每侧每轮预热 10 秒、测量 60 秒。表中的绝对值为各自 10 轮的中位数。百分比先计算每对 LQUIC 与 quic-go 的比值，再取中位数减一，和表中两个绝对值直接相除可能略有差异。双侧 95% 置信区间采用 10,000 次配对自助重采样。只有 RSS 判定对最终上界进行舍入。

脚本保留原始记录。若退出码非零，查看 `matrix.log` 和 `scale.log`，区分执行错误、样本有效性与指标判定。只复测 1 KiB 同载延迟时，可在仓库根目录运行以下命令，指定新的输出目录。

```sh
python3 -B benchmarks/compare.py /tmp/lquic-rpc-9000 --split --cases rpc \
  --rate 9000 --procs 2 --rounds 10 --warm-seconds 10 --seconds 60 --histograms
python3 -B benchmarks/check.py /tmp/lquic-rpc-9000
```

[完整统计数据](docs/performance/v1.0.0/metrics.json) · [原始记录复算与图表生成](docs/performance/v1.0.0/README.md) · [双机实验配置](experiments/canary/README.md)

## 开发

部署前可参照[验证指南](docs/release-validation.md)和 [Linux 双机实验](experiments/canary/README.md)，在目标网络验证监控、回滚和实际容量。

- 设置 `server.Config.PacketWorkers` 可在同一个 UDP 端口上启用多个调度器。零和一均使用默认单工作协程。多工作协程模式下，用 `srv.WorkerQueueDrops()` 观察队列溢出。详见[规模测试](experiments/scale/README.md)。
- 参阅[拥塞控制选型与实测结果](docs/controller-selection.zh-CN.md)和 [Linux 测试配置](experiments/network/PROFILES.md)。发送端用 `QUICConfig.CongestionControl` 选择算法。默认 `newreno` 每次拥塞事件将窗口减半，`reno` 保留 70%，两者都保留最小窗口。
- 通过[网络测试](experiments/network/README.md)验证丢包、延迟、拥塞控制与互通。[聚合监控指标](metrics/README.md)只应开放在受保护的内部诊断端点。

[拥塞控制验收](experiments/network/README.md#controller-qualification)在直连上比较 NewReno、Reno 和 CUBIC，在持续随机丢包时比较 BBRv1 和 BBRv2。auto 需要在两种链路上分别达标。每个适用场景相对于 quic-go 的配对吞吐比 95% 置信区间下界必须大于 1.00。报告也保留其他场景的实测结果。

[持续集成](.github/workflows/native.yml) 在 Linux、macOS 和 Windows 上运行 Go 1.27.x 测试，并在 Linux 上检查 Go 1.26.x 兼容性。

```sh
go mod verify
go test -mod=readonly -count=1 ./...
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 ./...
(cd benchmarks && go test -mod=readonly -count=1 ./...)
```

要查看数据包保护和传输层的耗时及内存分配，可运行以下基准。[对照测试指南](benchmarks/README.md) 还包含 HTTP/3、原生流、持续大流和混合负载测试。

```sh
go test -run '^$' -bench . -benchmem ./internal/packetprotection ./internal/transport
```

报告结果时请注明 Go 版本、操作系统、架构、并发度、包长设置和测试时长，并区分本机回环与跨主机测试。

## 参与贡献

请在 [GitHub Issues](https://github.com/luzhuzai/LQUIC/issues) 中提供复现步骤、预期与实际行为。提交修复时请附回归测试。涉及协议行为的变更请注明对应规范和互操作范围。

**请私下报告疑似漏洞**，具体方式见[安全策略](SECURITY.md#报告安全问题)。

## 许可证

LQUIC 采用 [MIT 许可证](LICENSE)。
