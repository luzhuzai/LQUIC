# 双向请求流上的 103、正文与尾部字段

现在请求 HEADERS 已经由 QPACK 编码。假设上传程序先发 `abc`，看到服务器的 `ready` 才生成余下 8192 字节。若客户端坚持“先上传完，再读响应”，双方将永远等不到下一步。要让这个例子成立，需要两个独立条件。协议允许响应提前开始，客户端实现也必须在上传阻塞时继续读取。

<ProtocolFigure kind="http" />

## 一条双向流，两条有序字节序列

普通请求使用客户端新建的双向 QUIC 流。响应沿同一条流的相反方向返回。每个方向有自己的偏移和 FIN，HTTP/3 没有 END_STREAM 帧标志。把实验按读写依赖展开，每一步只等待上一步所需的最少信息。

| 阶段 | 客户端 → 服务端 | 服务端 → 客户端 |
| --- | --- | --- |
| 开始上传 | POST 请求 HEADERS，DATA 载荷累计 `abc` | 读够三个字节 |
| 允许继续 | 上传程序等待反馈，发送方向仍然打开 | 103 信息响应 HEADERS、最终响应 HEADERS、DATA 载荷 `ready` |
| 上传结束 | 余下 8192 字节、尾部 HEADERS 含 X-Upload、FIN | 读到请求正文结束，验证尾部 |
| 响应结束 | 读取回显与尾部 | 回显余下 8192 字节、尾部 HEADERS 含 X-Sum、FIN |

103 只提供提前提示，客户端要继续找最终响应。尾部字段同样使用 HEADERS，却不能再带 `:status` 或 `:method` 等伪头字段。这里按载荷总数记账，一次应用写入可能分成多个 DATA 帧。

## 先找出客户端哪里能并行

在 `RoundTrip` 的发送路径中，带正文且无需等待 100 Continue 的普通上传可以走 `async` 分支。注意最后一行的缩进。

[http3/client_exchange.go · L209–226](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L209-L226)

~~~go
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

后台协程先写请求头，再由 `x.upload` 读取正文。即使正文来源是阻塞的 `io.Pipe`，当前协程仍能进入 `peer.readResponse`。若去掉外层的 `go`，上传可能卡在第二次读取，调用者拿不到响应，自然无法通知写端继续。

## 服务端只读前缀就作答

测试中的处理函数用 `io.ReadFull` 核对 `abc` 后执行以下步骤。

[http3/streaming_test.go · L52–63](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L52-L63)

~~~go
w.WriteHeader(http.StatusEarlyHints)
w.Header().Set("Trailer", "X-Sum")
if _, err := io.WriteString(w, "ready"); err != nil {
	t.Error(err)
	return
}
w.(http.Flusher).Flush()
rest, err := io.ReadAll(r.Body)
if err != nil {
	t.Error(err)
	return
}
~~~

`WriteHeader` 先给出 103。随后声明尾部名、写入 `ready` 并显式刷新，让对方有机会在整个处理函数返回前读到它。接下来才调用 `io.ReadAll`。若把这行移到写 `ready` 前面，服务器会等客户端关闭上传，而上传程序恰好在等 `ready`。

<AppFigure kind="messages" />

## 用反馈通道证明响应早于上传结束

[http3/streaming_test.go · L84–91](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L84-L91)

~~~go
if _, err := writer.Write([]byte("abc")); err != nil {
	return
}
select {
case <-feedback:
	_, _ = writer.Write(payload)
case <-ctx.Done():
}
~~~

这里的 `feedback` 是测试进程内的 Go 通道。正常路径上，管道写端只写三个字节就停住。超时分支用于打破错误实现造成的无限等待。客户端通过 `httptrace` 检查 103，然后才读响应正文。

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

读满五个字节且内容匹配，才关闭 `feedback`。所以尾部的 8192 字节若能完整回显，就证明反馈发生在上传结束之前。服务端读完请求才核对 `X-Upload: done`，客户端读完响应才核对 `X-Sum`。

最后核算一次字节数。请求正文是 8195 字节，响应正文是 8197 字节，`X-Sum` 却是 8192，因为处理函数只计算 `rest` 的长度。对本例这样的普通 POST 消息，若声明 Content-Length，应核对相应方向所有 DATA 载荷总长，帧头、103 和尾部字段都不计入。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestStreamingDuplexAndTrailers`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L45)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestStreamingDuplexAndTrailers$' ./http3
~~~

**核对依据**　[RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) · [RFC 9114 §4.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.2) · [RFC 9114 §6.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.1) · [http3/streaming_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L45) · [http3/body.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/body.go)

看到 `ready` 时响应已开始，上传尚未结束。服务器此刻能否把处理名额交给另一个请求？下一课让[三个请求竞争一个名额](./server)。
