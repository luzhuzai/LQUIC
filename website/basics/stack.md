# 从 HTTP/2 到 HTTP/3，谁来复用请求和响应？

[上一节](./architecture)看到一个包能携带两条流的内容。浏览器要用这项能力，还要决定如何把一个请求放进一条流。在 Go 里，你可能只写了 `http.Client.Do(req)`。同一个 GET 请求经 HTTP/2 或 HTTP/3 发出去，接收方都能看到方法、路径和请求头。变化发生在这些语义如何编码、如何传输。

## 对齐两条 HTTPS 路径

<BasicFigure kind="stack" />

| 需要解决的问题 | 常见的 HTTPS / HTTP/2 | HTTP/3 |
| --- | --- | --- |
| 表达请求和响应 | HTTP 方法、状态码、字段 | 同样的 HTTP 语义 |
| 编码头部 | HPACK | QPACK |
| 并发请求 | HTTP/2 在一条字节流上复用帧 | 每个请求使用一条客户端发起的 QUIC 双向流 |
| 保护通信 | TLS 握手和 TLS 记录层 | 使用 TLS 1.3 握手，由 QUIC 保护包 |
| 可靠、有序的传递单位 | 一条 TCP 字节流 | 每条 QUIC 流各自的字节序列 |
| 交给 IP 的传输协议 | TCP | UDP |

**HTTP 版本、TLS 版本和 QUIC 版本是三个维度。** 看到 HTTP/3 不能推断它使用 QUIC v2。看到 UDP 端口 443 也不能确定上面跑的一定是 HTTP/3。

## 一次请求怎样落到流上

假设浏览器已经建立了 QUIC 连接。TLS 握手期间，双方用应用层协议协商（ALPN）选定 `h3`。HTTP/3 端点建立自己的控制流并交换 SETTINGS 等连接级信息。控制流是单向的，不用来放普通网页响应。

客户端发起一条双向请求流。下表的两列表示**同一条流的两个方向**。

| 客户端 → 服务端 | 服务端 → 客户端 |
| --- | --- |
| HEADERS，含方法和路径等 | HEADERS，含状态码等 |
| 可选的 DATA，请求正文 | 可选的 DATA，响应正文 |
| 可选的尾部 HEADERS，结束发送 | 可选的尾部 HEADERS，结束发送 |

每个方向都有独立的偏移和结束状态。服务端可以在请求正文还没传完时开始响应。另一个请求使用另一条双向流。

## TLS 和 QUIC 如何分工

TLS 1.3 处理身份验证、密码套件协商和密钥协商。QUIC 用 CRYPTO 帧搬运 TLS 握手消息，依据 TLS 提供的秘密派生包保护密钥。正常应用数据走 STREAM 等帧，QUIC 将这些帧组成受保护的包。

因此排查握手问题时，既要看 TLS 证书和 ALPN，也要看 QUIC 有没有把握手数据传到对端。排查响应头迟到时，还要考虑 QPACK。若头部引用的动态表项尚未到达，即使这条请求流字节完整，解码也可能等待。

## 用同一条请求流验证全双工

```sh
go test -count=1 -v -run '^TestStreamingDuplexAndTrailers$' ./http3
```

对照 [streaming_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L45) 追踪如下过程。

1. 客户端先写入 `abc`，然后等待服务器的反馈。
2. 服务端读出三个字节，发送 103 Early Hints，再写出 `ready` 并刷新。
3. 客户端读到 `ready`，允许写入剩余的 8 KiB 数据。
4. 服务端回显后续数据，双方检查请求和响应的尾部字段。

如果服务端必须读完整个请求才开始回写，第一步与第二步将互相等待。测试通过说明在这组条件下，LQUIC 可以边上传边接收响应。

## 从一次等待反推客户端实现

把应用的约定画成一条依赖链。要发完上传正文，先得读到 `ready`。要读到 `ready`，先得开始处理响应。如果客户端把“开始处理响应”排在“发完上传正文”之后，就会绕回原点，网络即使完全无丢包也无法推进。

在客户端交换代码里，沿着有正文、无需等 `100 Continue` 的普通 POST 分支读。`go func` 启动的任务负责发请求，原来的执行路径可以继续读响应。

[http3/client_exchange.go · L207–226](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L207-L226)

~~~go
if (body == nil || body == http.NoBody) && len(req.Trailer) == 0 {
	x.upload(nil, 0, t.ResponseHeaderTimeout)
} else if async {
	// Queue the header and the first DATA frame from the same goroutine.
	// Headers are sent before any potentially blocking read of the body.
	go func() {
		if e := writeFrame(stream, frameHeaders, headers); e != nil {
			x.cancel(e)
			_ = stream.CancelRead(errRequestCanceled)
			_ = stream.CancelWrite(errRequestCanceled)
			x.closeBody()
			x.completeHalf()
			return
		}
		x.upload(nil, 0, t.ResponseHeaderTimeout)
	}()
} else {
	go x.upload(allow, wait, t.ResponseHeaderTimeout)
}
resp, err := peer.readResponse(stream, req, received100)
~~~

这两个动作能并行，仍要保证每个方向自己的次序。请求方向先发头部再传正文。响应方向可以先收到 103 这样的信息性响应，再收到最终响应及其正文。测试真正用来解除等待的是正文里的五个字节，单收到 103 还不够。

[http3/streaming_test.go · L52–59](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L52-L59)

~~~go
w.WriteHeader(http.StatusEarlyHints)
w.Header().Set("Trailer", "X-Sum")
if _, err := io.WriteString(w, "ready"); err != nil {
	t.Error(err)
	return
}
w.(http.Flusher).Flush()
rest, err := io.ReadAll(r.Body)
~~~

服务端在读完剩余正文**之前**刷新输出。这一步也很重要。若只是把 `ready` 放在本地写缓存里，即使客户端并行读写，双方仍可能卡在同一处。再看客户端何时允许下一次写入。

[http3/streaming_test.go · L106–117](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L106-L117)

~~~go
b := make([]byte, 5)
if _, err = io.ReadFull(resp.Body, b); err != nil || string(b) != "ready" {
	t.Fatalf("prefix=%q %v", b, err)
}
close(feedback)
body, err := io.ReadAll(resp.Body)
if err != nil || !bytes.Equal(body, payload) {
	t.Fatalf("streamed %d/%d, %v", len(body), len(payload), err)
}
if got := resp.Trailer.Get("X-Sum"); got != fmt.Sprint(len(payload)) {
	t.Fatalf("response trailer=%q", got)
}
~~~

先按长度读满并核对内容，再关闭 `feedback` 通道唤醒写入者。这里关闭的是本机 Go 程序用于同步的通道，HTTP 请求流还需要继续传输。后面的正文比对用来排除一种假成功情况，即客户端虽然收到早期响应，却丢掉了剩余上传数据。

::: details 自测 · 为什么换成 HTTP/3 后仍可能出现头部等待？
QUIC 的交付顺序以流为单位。QPACK 的动态表更新可能走另一条流，解码必须等到被引用的表项可用。传输层的独立交付无法消除这类应用层依赖。
:::

**讨论题**　如果 POST 上传中途收到错误响应，客户端还需不需要继续发送请求体？想想哪些决定属于 HTTP，哪些动作属于传输层。

[HTTP/3 消息交换](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) · [QUIC 与 TLS 的接口](https://www.rfc-editor.org/rfc/rfc9001.html#section-4) · [QPACK 的阻塞流](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2)

HTTP/3 的 3 指应用协议版本。抓包里真正标识 QUIC 版本的字节在哪里？去[对照 v1 和 v2 的 Initial](./versions)。
