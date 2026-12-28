# GOAWAY 如何让服务端优雅停机

[取消搜索](./cancel)时，用户决定不再等一个结果。现在反过来，服务器要部署新版，仍希望把正在生成的结果交付给用户。立刻关掉 QUIC 连接会中断旧请求，继续接纳新请求又可能永远等不到空闲。HTTP/3 在两者之间提供了一步可观察的通知。

## 为什么流 0 已经接纳，GOAWAY 却写 4

这里只讨论**服务端发给客户端**的 GOAWAY。它在已有控制流上给出一个请求流 ID，表示从这个编号开始的请求不会被处理。客户端双向流号依次为 0、4、8。假设只接纳了流 0，边界就是 4。使用最短编码，帧的三个字节为 `07 01 04`，依次是帧类型、载荷长度和边界值。

<AppFigure kind="drain" />

收到通知后，客户端不再在原连接上发起新请求。已经发出的流 4 及以上请求可以按未处理对待。流 0 仍可能成功，也可能在交付前失败。低于边界不等于已经完成。如果连续收到多次 GOAWAY，边界可以收紧，不能增大。客户端发向服务器的 GOAWAY 则采用 Push ID，不能套用这张图。

## 从请求准入到控制流

在[服务端准入](./server)中，`beginRequest` 用 `max(旧值, id+4)` 记录每条连接的边界。停机时先停止接纳，在同一把锁下取得这些值的副本，再放开锁去写网络。

[http3/shutdown.go · L56–68](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/shutdown.go#L56-L68)

~~~go
func (s *Server) Shutdown(ctx context.Context) error {
	s.mu.Lock()
	s.closed = true
	ep := s.endpoint
	if s.stopAccept != nil {
		s.stopAccept()
	}
	peers := make(map[*peerControlState]uint64, len(s.peers))
	for p, id := range s.peers {
		peers[p] = id
	}
	s.mu.Unlock()
	sent := make(chan struct{}, len(peers))
~~~

锁内的 `s.closed = true` 保证稍后进入准入检查的请求无法再取得名额。复制 `s.peers` 让后面的发送过程有稳定的遍历对象，原表中连接的退出也可以继续进行。

[http3/shutdown.go · L69–79](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/shutdown.go#L69-L79)

~~~go
for p, id := range peers {
	if p.webtransport != nil {
		p.webtransport.drain()
	}
	go func() {
		// Largest client-initiated bidirectional ID is 2^62 - 4.
		if err := p.sendID(frameGoAway, min(id, (1<<62)-4)); err != nil {
			p.fail(errInternal, err)
		}
		sent <- struct{}{}
	}()
~~~

每个对端收到自己的边界。即使服务器上另一个客户端已经开到流 80，也不会改变本例中的 4。最外层的 `min` 避免产生超过最大客户端双向流 ID 的值。

## 还没拿到流 ID 的请求怎么办

[http3/client_requests.go · L30–38](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_requests.go#L30-L38)

~~~go
// reject wakes blocked stream allocators as well as unprocessed requests.
// Do not perform stream I/O on the control-stream reader's goroutine.
func (requests clientRequests) reject(id uint64) {
	for r := range requests {
		if r.stream == nil || r.stream.ID() >= id {
			r.cancel(ErrRequestRejected)
		}
	}
}
~~~

左半个条件检查仍在等开流的请求。没有流号也要被唤醒，否则可能一直等旧连接归还名额。右半个条件筛掉编号不小于边界的请求。这里取消的是对应请求的上下文，流 0 的响应方向仍可继续读取。

## 如何证明停机没有截断响应

`TestGracefulShutdown` 的 Handler 先关闭 `started`，再阻塞于 `release`。确认业务已经开始后，测试异步调用 `Shutdown`，并等 `Serve` 返回 `http.ErrServerClosed`。此刻监听循环已经结束，停机函数仍应在等待。

[http3/streaming_test.go · L291–309](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L291-L309)

~~~go
for !p.draining() {
	select {
	case err := <-closed:
		t.Fatalf("shutdown completed before active request: %v", err)
	case <-time.After(time.Millisecond):
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
}
if p.rejected(0) || !p.rejected(4) {
	t.Fatal("wrong GOAWAY cutoff")
}
close(release)
if err = <-result; err != nil {
	t.Fatal(err)
}
if err = <-closed; err != nil {
	t.Fatal(err)
}
~~~

测试等客户端进入排空状态，检查 `rejected(0)` 为假、`rejected(4)` 为真，然后才放开 Handler。客户端必须完整读到 `delivered`，最终停机也要成功。若处理仍在进行时就关连接，这两个条件无法同时满足。

另一个测试专门检查收到 GOAWAY 后新请求的去向。

[http3/client_exchange_test.go · L212–223](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange_test.go#L212-L223)

~~~go
clientSendOK(t, st)
if r := clientReply(t, f.ctx, result); r.err != nil || r.resp.StatusCode != 200 {
	t.Fatal(r.err)
}
next := f.tr.asyncRequest(req.Clone(f.ctx))
nextConn, st := f.accept(t)
if conn == nextConn {
	t.Fatal("reused draining connection")
}
f.settings(t, nextConn)
clientSendOK(t, st)
if r := clientReply(t, f.ctx, next); r.err != nil || r.resp.StatusCode != 200 {
~~~

先在原连接上收完 200，再通过相同 Transport 发起一次新请求，要求接受到的连接对象已经改变。与上一课要求复用原对象恰好相反，差别在于这次已经收到连接级通知。生产环境还要考虑停机期限，快照的 `Shutdown(ctx)` 超时会返回上下文错误，不承诺所有响应已交付。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)中分别运行，比较观察到的流 ID 和连接对象。

~~~sh
go test -count=1 -v -run '^TestGracefulShutdown$' ./http3
go test -count=1 -v -run '^TestClientGoAwayKeepsAcceptedRequest$' ./http3
~~~

**核对依据**　[RFC 9114 §5.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-5.2) · [RFC 9114 §7.2.6](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.6)

新请求换到另一条连接时，TLS 并不能沿用旧连接的 1-RTT 包保护状态。接下来在[握手模拟器](../experiments/handshake)里重建一次连接，标出两端何时具备处理应用数据的密钥。
