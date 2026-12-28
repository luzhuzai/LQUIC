# 取消请求后还能复用原连接吗？

浏览器正在同一条连接上下载图片和等待搜索结果。用户改了搜索词，只希望取消旧搜索。此时要回答两个问题。客户端还要不要读取这一次响应？同一连接的其他流还能不能继续用？

## 从发送方向判断该停止什么

| 事件 | 接收这个信号的一端该做什么 | 另一方向 |
| --- | --- | --- |
| 收到 STOP_SENDING | 停止向对方发送这条流的数据，按 QUIC 规则处理发送侧重置 | 仍可接收对方的数据 |
| 收到 RESET_STREAM | 得知对方终止了发送方向，接收侧按重置处理 | 发送方向独立 |
| 用户取消整个请求 | 停止本请求仍在进行的发送和接收 | 无需关闭其他请求流 |

例如上传超出限制，服务端可以返回 413，并告知客户端无需继续发送请求正文。若客户端一看到写方向被中止就丢掉读方向，应用会失去本来可用的拒绝原因。反过来，用户主动取消搜索时继续等响应又会浪费资源。

<AppFigure kind="cancel" />

## watch 如何区分写端中止和用户取消

[http3/client_exchange.go · L49–66](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L49-L66)

~~~go
func (x *clientExchange) watch() {
	stopped := x.stream.WriteAborted()
	for {
		select {
		case <-x.finished:
			return
		case <-stopped:
			stopped = nil
			x.closeBody()
			continue
		case <-x.ctx.Done():
			select {
			case <-x.finished:
				return
			default:
			}
		case <-x.peer.conn.Done():
		}
~~~

`WriteAborted` 分支关闭上传来源，让可能阻塞在 `Body.Read` 的上传协程有机会退出。将 `stopped` 赋为 `nil` 后，这个分支在后续 `select` 中被禁用，避免一直从已关闭的通道读取。关键是 `continue`，它保留响应方向。

请求上下文结束时，代码再检查一次 `finished`。若交换确实还在进行，就会走到下方清理路径。连接本身结束也会到达这里。

[http3/client_exchange.go · L67–74](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L67-L74)

~~~go
_ = x.stream.CancelRead(errRequestCanceled)
_ = x.stream.CancelWrite(errRequestCanceled)
x.closeBody()
<-x.headerDone
if x.body != nil {
	x.body.finish(errRequestCanceled)
}
return
~~~

`CancelRead` 和 `CancelWrite` 都针对 `x.stream`，使用 HTTP/3 请求取消错误码。随后等待 `headerDone` 有一个并发上的理由。处理响应头的协程可能正在把 `resp.Body` 赋给 `x.body`，也可能在赋值前就失败。它通过延迟关闭 `headerDone` 表示这一步已有结论，监听协程这时才判断是否需要收尾响应体。

## 服务端如何知道该退出

[http3/response.go · L236–242](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/response.go#L236-L242)

~~~go
func (s *Server) runHandler(stream *transport.Stream, req *http.Request, peer *peerControlState, push bool) {
	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	defer req.Body.Close()
	stop := stream.AfterAbort(cancel)
	defer stop()
	w := &responseWriter{peer: peer, stream: stream, req: req, header: make(http.Header), push: push}
~~~

服务端从原请求派生出可取消的上下文，在流中止时触发 `cancel`，随后把这个上下文随请求传给 Handler。应用需要监听 `r.Context().Done()`，或把上下文传给耗时任务。协议能发出取消信号，却不能撤销已经发生的数据库写入。

## 用对象身份验证连接仍在

测试先让 `/wait` 的处理函数关闭 `started` 通道，再阻塞于 `r.Context().Done()`。客户端收到 `started` 才保存连接并取消。少了这道同步，可能测到的只是拨号前取消。

[http3/streaming_test.go · L335–349](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L335-L349)

~~~go
tr.mu.Lock()
var peer *clientConn
for cc := range tr.conns {
	peer = cc
}
tr.mu.Unlock()
cancel()
if err := <-result; err != context.Canceled {
	t.Fatalf("request cancellation = %v", err)
}
select {
case <-canceled:
case <-ctx.Done():
	t.Fatal("handler did not receive cancellation")
}
~~~

这里同时要求客户端返回 `context.Canceled`，服务端也发出 `canceled` 通知。二者缺一都不能证明取消已跨过协议栈到达应用。

[http3/streaming_test.go · L350–364](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L350-L364)

~~~go
second, _ := http.NewRequestWithContext(ctx, "GET", base+"/ok", nil)
resp, err := tr.RoundTrip(second)
if err != nil {
	t.Fatal(err)
}
defer resp.Body.Close()
data, err := io.ReadAll(resp.Body)
if err != nil || string(data) != "ok" {
	t.Fatalf("follow-up = %s, %v", data, err)
}
tr.mu.Lock()
defer tr.mu.Unlock()
if _, kept := tr.conns[peer]; !kept || len(tr.conns) != 1 {
	t.Error("cancellation closed a shared connection")
}
~~~

再次请求使用尚未取消的父上下文。既核对正文 `ok`，也检查原 `peer` 仍在池里且池中只有一个连接对象。仅检验第二次请求成功，无法排除关闭原连接后重新拨号。

最后区分另外两种操作。服务端 GOAWAY 指定不再接纳的请求流 ID 下界，已经接纳的请求可以继续。关闭连接则影响所有剩余流。对于本页的 `/wait`，确认处理函数已经开始执行，重试前必须考虑业务幂等性，不能套用[未处理即拒绝](./server)的判断。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestCancelRequestKeepsConnection`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L312)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestCancelRequestKeepsConnection$' ./http3
~~~

**核对依据**　[RFC 9114 §4.1.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1) · [RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2) · [http3/client_exchange.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L49) · [http3/client_shutdown.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_shutdown.go) · [http3/streaming_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go)

本次测试把保留原连接作为成功条件。若服务端主动发出 [GOAWAY](./drain)，同样的下一次请求反而需要离开原连接。边界取决于哪个流 ID？
