# HTTP/3 客户端如何共享连接

十个协程几乎同时向同一站点请求 `/0` 到 `/9`。每个请求的路径不同，能不能只拨号一次？即使十个响应头都回来了，这条连接能不能作为空闲连接关闭？两个问题需要沿着同一个 `clientConn`，分别看它何时进入池、何时不再有人使用。

## 复用连接的前提

把 `http3.NewTransport` 的结果交给 `http.Client`，或像本页测试一样直接调用其 `RoundTrip`。同一批请求要共享这个对象。它专用于 HTTP/3，不能假定 UDP 失败会自动切换到 TCP。

HTTP/3 每个请求新建一条双向流。于是同一站点的十个请求有机会共享 TLS 握手、连接级设置和压缩状态，但响应字节靠各自流来区分。共享连接也意味着同受流数量、连接流控和拥塞窗口限制。十个协程不保证十条流同时可写。

## 两次 RoundTrip 如何等待同一次拨号

从 `acquireFor` 的地址处理开始。试着分别代入 `EXAMPLE.com` 和 `example.com:443`。

[http3/pool.go · L48–57](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/pool.go#L48-L57)

~~~go
u := url.URL{Host: authority}
host, port := u.Hostname(), u.Port()
if ip, parseErr := netip.ParseAddr(host); parseErr == nil {
	host = ip.String()
}
if port == "" {
	port = "443"
}
addr := net.JoinHostPort(host, port)
key := strings.ToLower(addr)
~~~

两者都会生成 `example.com:443`。路径不在池键内，显式的非默认端口则会改变结果。这个步骤只解决查找问题，仍须通过 TLS 校验并确认连接可用。

[http3/pool.go · L66–88](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/pool.go#L66-L88)

~~~go
cc := t.pool[key]
if cc != nil {
	select {
	case <-cc.ready:
		if cc.err != nil || cc.peer.closed() || cc.peer.draining() {
			cc = nil
		}
	default:
	}
}
if cc == nil {
	dialCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	cc = &clientConn{key: key, ready: make(chan struct{}), discarded: make(chan struct{}), cancel: cancel}
	t.pool[key] = cc
	if t.conns == nil {
		t.conns = make(map[*clientConn]struct{})
	}
	t.conns[cc] = struct{}{}
	go t.dial(dialCtx, addr, host, cc)
}
t.removeIdleLocked(cc)
cc.users++
t.mu.Unlock()
~~~

假设 A 先拿锁，发现没有记录。它创建带 `ready` 通道的对象，**先放入池，再异步拨号**，登记一个使用者后解锁。B 随后看到这个对象，若 `ready` 尚未关闭，就走 `default` 保留它，跳过新建分支，使 `users` 增至 2。若已就绪却报错、已关闭或正在排空，就不能再给新请求使用。

接下来，A 和 B 在锁外各自等待就绪、对象被丢弃或自身上下文结束。拨号使用独立超时，因此 A 的取消不会直接取消 B 的上下文。普通 1-RTT 请求能按默认设置开始，扩展 CONNECT 等操作还需要等对端声明能力。

<AppFigure kind="client" />

## 连接可用之后还要取得请求流

[http3/client_exchange.go · L142–149](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L142-L149)

~~~go
r, err := peer.openRequest(req.Context())
if err != nil {
	t.release(cc)
	closeBody()
	return nil, err
}
stream := r.stream
detach := bindRequestPriority(req, peer, stream)
~~~

每次调用 `openRequest` 都带自己的上下文。若在打开流时失败，本次已经增加的使用计数必须归还，还要关闭上传体。成功后优先级绑定到这条流，不会给其他九条流指定同一优先级。

一旦进入[全双工交换](./messages)，发送和接收哪个先结束都可能。想象 `/0` 已经发完请求，应用却仍在慢慢读取下载正文。

[http3/client_exchange.go · L30–36](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L30-L36)

~~~go
func (x *clientExchange) completeHalf() {
	if x.halves.Add(1) == 2 {
		close(x.finished)
		x.done()
		x.release()
	}
}
~~~

这里的 `halves` 属于一次交换，`users` 属于连接。前者从 0 加到 1 时连接引用仍在，第二个方向结束才会执行 `release`。所以 `RoundTrip` 返回并非使用结束，调用者要消费所需的正文并关闭 `resp.Body`。

## 检验复用与清理

`TestPooledConcurrentRequests` 让每个协程发送相同的 1536 字节 `X-Example`，逐一检查 `X-Echo` 与响应正文。相同的字段可检验内容，只有各不相同的路径回显才能发现请求与响应对错了号。

[http3/streaming_test.go · L147–164](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L147-L164)

~~~go
	group.Wait()
	tr.mu.Lock()
	if len(tr.conns) != 1 {
		t.Errorf("pooled connections=%d", len(tr.conns))
	}
	for cc := range tr.conns {
		if cc.users != 0 {
			t.Errorf("users=%d", cc.users)
		}
	}
	tr.mu.Unlock()
	tr.CloseIdleConnections()
	tr.mu.Lock()
	defer tr.mu.Unlock()
	if len(tr.pool) != 0 || len(tr.conns) != 0 {
		t.Fatal("idle connections retained")
	}
}
~~~

所有协程结束后，池里应恰好保留一条已无使用者的连接。执行 `CloseIdleConnections` 后，按地址索引的 `pool` 和跟踪连接对象的 `conns` 都应为空。这里检查的是最终状态。若要严格证明整个过程中只拨号一次，可另在 `Transport.dial` 入口计数，不能把最终的池大小等同于历史拨号次数。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestPooledConcurrentRequests`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/streaming_test.go#L120)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestPooledConcurrentRequests$' ./http3
~~~

**核对依据**　[http3/client_exchange.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_exchange.go#L116) · [http3/pool.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/pool.go#L39) · [http3/client_requests.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/client_requests.go#L40) · [http3/http3.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L126)

两端都完成时容易归还引用。如果应用在收到响应头前就放弃，能否只结束一次交换？通过[取消实验](./cancel)核对连接对象是否真的被保留。
