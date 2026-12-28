# 连接容量与 HTTP/3 请求准入

[CPU 微基准](./cpu)固定了一条连接和一组在途记录。服务端还需要同时处理很多连接，每条连接又有自己的流和请求。先选定要限制的那一层。

同一条连接上的 1000 个请求和 1000 条连接各一个请求，即使并发请求数相同，握手、路由、计时器和缓冲开销也不同。容量计划里应分开统计已建立连接、正在握手的连接、活跃流和正在运行的 Handler。

## 先估算常驻缓冲，再设请求上限

举例说，若有 5000 条活跃连接，每条平均持有 64 KiB 可归属的业务缓冲，总量约 312.5 MiB。还没计算 Go 对象、栈、套接字缓冲和进程其他开销。流控额度也不能直接当作已经分配的堆内存。

下方测试把 MaxConcurrentRequests 设为 1。第一个 /hold 刷新响应头后阻塞，第二个 /blocked 应得到 ErrRequestRejected。此时检查统计中的一个活跃请求和一次拒绝。释放第一个请求并等待活跃数回到 0，再请求 /next 应恢复成功。

<EngineeringFigure kind="scale" />

## 把一个请求名额从占用追到释放

先考虑有 100 条连接时，每条同时到达 20 个普通请求。如果只给每条连接设置流数上限 20，理论上仍可能有 2,000 个请求争抢业务资源。若每个请求都需等待数据库，数据库可同时服务的数量也不会随连接数增长。要保护全局资源，得有跨连接共享的计数。

[http3/shutdown.go · L30–45](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/shutdown.go#L30-L45)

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
~~~

`active` 和 `MaxConcurrentRequests` 都在服务器对象 `s` 上。互斥锁覆盖了检查上限和增加计数两步，否则两个同时到达的请求可能都看到最后一个空位。限制取 0 时跳过数量检查。关闭中的拒绝也会进入 `rejected` 计数，分析超载时要把关停时段分开。

[http3/http3.go · L233–245](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L233-L245)

~~~go
func (s *Server) serveIncomingStream(stream *transport.Stream, wt *wtConn, peer *peerControlState) {
	stop := s.headerDeadline(stream)
	defer stop()
	// A WebTransport data stream is part of an admitted session, even
	// during graceful shutdown. Other streams consume a request slot.
	if wt == nil {
		if !s.beginRequest(peer, stream.ID()) {
			peer.rejectRequest(stream)
			return
		}
		defer s.endRequest()
	}
	typ, err := readVarint(stream)
~~~

沿不涉及 WebTransport 的普通路径读。成功获取名额就登记 `defer s.endRequest()`，此时还没读到第一帧的类型。于是慢慢发送头部的客户端也可能占住名额。`ActiveRequests` 包括已经准入、尚在解析中的工作，业务 Handler 的实时数量可能更少。另一路径需先区分是否属于已有的 WebTransport 会话，见[分流逻辑](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L256-L277)。

### 为什么第一个请求必须先 Flush？

[http3/admission_test.go · L30–40](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission_test.go#L30-L40)

~~~go
tr, base := testHTTP3(t, func(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/hold" {
		w.(http.Flusher).Flush()
		select {
		case <-release:
		case <-ctx.Done():
			return
		}
	}
	_, _ = io.WriteString(w, "ok")
}, func(s *Server) { srv = s; s.MaxConcurrentRequests = 1 })
~~~

测试在同一执行路径里先发 `/hold` 再发 `/blocked`。如果前一个请求还没给出响应头，`RoundTrip` 可能还在等待，第二个请求就没有机会去争剩余名额。刷新让调用方先拿到响应，`release` 通道让服务端继续占着名额。这个顺序不靠猜测机器上要睡多少毫秒。

[http3/admission_test.go · L50–64](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission_test.go#L50-L64)

~~~go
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
if _, err = io.Copy(io.Discard, held.Body); err != nil {
	t.Fatal(err)
}
awaitH3State(t, ctx, func() bool { return srv.Stats().ActiveRequests == 0 })
next, err := get("/next")
~~~

在拒绝点同时检查连接数 1、活跃数 1、累计准入 1、拒绝 1。关闭通道后，测试读完旧响应并等服务器记账回零，再发新请求。[最终统计](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission_test.go#L69-L75)要求累计准入升到 2，峰值仍是 1。若拒绝路径误减计数，第一处会失败。若成功路径忘记释放，等待回零或后续请求就会失败。

这个试验固定为一条连接，跨连接共享的判断来自上面的服务器字段。要独立验证这一点，另开两个不共用连接池的客户端，让第二条已建立连接发 `/blocked`，其余时序保持一致，再核对连接数为 2 时的拒绝和恢复。

## 设计一次容量阶梯

先固定每连接一条流增加连接数，再固定连接数增加每连接并发。各档保持相同消息大小和到达方式。持续记录成功数、拒绝数、超时、P99、CPU、RSS、goroutine 数和回落后的基线。若失败请求被排除在延迟样本外，务必单独列失败率。

压力停止后，分别核对路由别名、连接池、等待队列和迟到定时任务是否回收。单请求准入测试能证明限制生效，无法给出可部署的最大连接数。

## 检查拒绝之后名额能否恢复 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestServerConcurrentAdmission`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission_test.go#L25)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestServerConcurrentAdmission$' ./http3
~~~

提高并发只能让更多请求有机会运行。若瓶颈变成同一条路径上可容纳的在途数据，继续放开名额只会增加等待。下一篇看[不同拥塞控制器如何调整窗口和速率](./algorithms)。

**核对依据**　[server/server.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/server.go) · [server/packet_loop.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go) · [http3/admission.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/admission.go) · [http3/pool_idle.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/pool_idle.go)
