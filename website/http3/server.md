# HTTP/3 服务端如何接纳和拒绝请求

服务端只允许一个请求处于处理中。第一个请求 `/hold` 已把响应头发给客户端，还没有返回正文。此时同一客户端又发 `/blocked`。第二个请求会排队、收到 HTTP 503，还是在进入 Handler 之前就被拒绝？

## 开流名额、处理名额与读头期限

| 资源 | 作用域 | 耗尽时需要关注的现象 |
| --- | --- | --- |
| QUIC 双向流名额 | 连接的一种流类型 | 客户端可能还在等开流许可 |
| `MaxConcurrentRequests` | 这个 Server 的请求准入 | 新流已存在，但未必能执行处理函数 |
| `ReadHeaderTimeout` | 单条流的头部阶段 | 请求头收不齐，或解码还在等 QPACK 指令 |

HTTP/3 的 [H3_REQUEST_REJECTED](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.1) 表示服务端没有进行应用处理。HTTP 503 则是一条已经形成的 HTTP 响应。两者在客户端一个可能表现为 `RoundTrip` 错误，另一个要从 `resp.StatusCode` 读取。

## 入口如何把 QUIC 流交给 HTTP

[http3/http3.go · L109–124](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L109-L124)

~~~go
func ConfigureTLSConfig(config *tls.Config) *tls.Config {
	if config == nil {
		config = &tls.Config{}
	} else {
		config = config.Clone()
	}
	config.NextProtos = []string{alpnH3}
	return config
}

func NewServer(handler http.Handler, tlsConfig *tls.Config, quicConfig *lquic.QUICConfig) *Server {
	if handler == nil {
		handler = http.DefaultServeMux
	}
	return &Server{Handler: handler, TLSConfig: ConfigureTLSConfig(tlsConfig), QUICConfig: quicConfig}
}
~~~

`NewServer` 接收 `http.Handler`、TLS 配置和可选 QUIC 配置。非空 TLS 配置经克隆后，把新副本的 ALPN 列表设为 `h3`。调用者仍需准备证书。传入空 Handler 时使用 `DefaultServeMux`。

`ListenAndServe` 启动原生端点，已有端点则可传给 `Serve`。顺着连接处理函数 `serveConn` 往下读。

[http3/http3.go · L221–230](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L221-L230)

~~~go
if !peerControl.awaitSettings(s.SettingsTimeout) {
	return
}
for {
	stream, err := conn.AcceptStream(ctx)
	if err != nil {
		return
	}
	go s.serveIncomingStream(stream, wt, peerControl)
}
~~~

这个实现先等对端 SETTINGS，再接受双向流。每条新流独立执行 `serveIncomingStream`。如果没有启用 WebTransport，它读首个帧类型前就做准入检查。启用时要先辨认属于已有会话的数据流，普通请求才占新的处理名额。由此可见，限制请求量也无法直接限制所有接流协程的数量。

<AppFigure kind="server" />

## 跟踪三次准入

[http3/shutdown.go · L30–51](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/shutdown.go#L30-L51)

~~~go
func (s *Server) beginRequest(p *peerControlState, id uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.MaxConcurrentRequests > 0 && s.active >= s.MaxConcurrentRequests {
		s.rejected++
		return false
	}
	if _, ok := s.peers[p]; !ok {
		return false
	}
	s.peers[p] = max(s.peers[p], id+4)
	s.active++
	s.admitted++
	s.peak = max(s.peak, s.active)
	return true
}

func (s *Server) endRequest() {
	s.mu.Lock()
	s.active--
	s.mu.Unlock()
}
~~~

上限检查和增加 `active` 在同一把锁下完成，两个同时到达的请求不会都看到最后一个空位。`active` 是整个服务端的计数。`s.peers[p]` 另按连接跟踪已接纳请求之后的流 ID 界限，供停机时发送 GOAWAY 使用。客户端双向流 ID 每次增加 4，所以这里出现 `id+4`。

1. `/hold` 进入，`active` 和 `admitted` 都变成 1。成功分支注册 `defer s.endRequest()`。服务端随后读 HEADERS，调用 `decodeRequest` 校验字段并构造请求，以 `messageBody` 包装正文，最后由 `runHandler` 调用 `ServeHTTP`。此时只刷新响应头不会归还名额。
2. `/blocked` 令 `s.active >= s.MaxConcurrentRequests` 成立，`rejected` 增至 1。调用方进入下列拒绝分支。

[http3/admission.go · L57–65](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission.go#L57-L65)

~~~go
// Even an unread HEADERS might hold dynamic table references at the peer.
// A reset without QPACK Stream Cancellation leaves those references pinned.
func (p *peerControlState) rejectRequest(st *transport.Stream) {
	_ = st.CancelWrite(errRequestRejected)
	_ = st.CancelRead(errRequestRejected)
	if err := p.decoder.Cancel(st.ID()); err != nil {
		p.fail(errClosedCriticalStream, err)
	}
}
~~~

两个方向都停止。即使本端尚未读取 HEADERS，对端也可能已经引用动态表项，所以还要通知 QPACK 解码器取消此流。正常拒绝只影响这条流。若连关键的压缩反馈都发不出去，才会进入这里的连接错误分支。

3. `/hold` 的处理函数退出，清理后 `active` 回到 0，`/next` 可以进入。累计接纳变成 2，峰值仍是 1。

## 用 Flush 和通道固定并发时序

[http3/admission_test.go · L45–59](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission_test.go#L45-L59)

~~~go
held, err := get("/hold")
if err != nil {
	t.Fatal(err)
}
defer held.Body.Close()
if rsp, err := get("/blocked"); !errors.Is(err, ErrRequestRejected) {
	if rsp != nil {
		rsp.Body.Close()
	}
	t.Fatalf("over limit = %v", err)
}
if got := srv.Stats(); got != (ServerStats{Connections: 1, ActiveRequests: 1, PeakRequests: 1, AdmittedRequests: 1, RejectedRequests: 1}) {
	t.Fatalf("while blocked: %+v", got)
}
close(release)
~~~

`/hold` 先 `Flush` 再等 `release`，让第一个 `RoundTrip` 能返回，同时刻意保住名额。测试要求第二次出现 `ErrRequestRejected`，并在释放之前核对一条连接、一个活跃请求、一次接纳、一次拒绝。释放后它还读完第一条响应，等待活跃数归零，再检查 `/next` 返回 `ok` 和最终计数。若只用定时休眠，就难以证明两次请求确实竞争过同一个名额。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestServerConcurrentAdmission`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission_test.go#L25)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestServerConcurrentAdmission$' ./http3
~~~

**核对依据**　[http3/http3.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L135) · [http3/admission.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission.go) · [http3/response.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/response.go) · [RFC 9114 §3.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-3.2)

服务端只统计到一条连接，仍能先后接纳两个请求。把观察点移到[客户端连接池](./client)，看多个协程如何等待同一次拨号，又分别申请自己的请求流。
