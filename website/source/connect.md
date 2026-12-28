# 建连时的 Retry、Accept 与握手等待

[解析 Initial](./parse)告诉我们包的边界以及从哪里取握手数据。它还没有回答地址是否已验证、连接能否交给调用者。

收到第一份 UDP 报文，服务端就该让 `Accept` 返回吗？如果只要能解析头部就分配并长期保存所有状态，错误输入也会占用连接名额。如果一定等到确认全部握手才交给上层，又会把连接准入和握手完成绑死。这个版本把几个时刻拆开。先画出三个观察点，再读对应的条件。

| 观察点 | 能推断什么 | 还要继续看什么 |
| --- | --- | --- |
| 客户端已经启动 | 本地开始握手 | 首轮协商能否继续 |
| 服务端已将连接排入 accepted | 对应连接通过本地新连接检查 | TLS 是否完成，使用 `AwaitHandshake` |
| 客户端 `ConnectContext` 成功 | 已观察到 Established | [握手确认](./handshake)还要看客户端收到的证据 |

## 客户端何时返回成功

客户端 ConnectContext 从配置和 UDP 套接字准备连接，调用 conn.Start，再经 negotiateInitial 处理首轮协商。函数返回的 conn 会重新赋值，调试时要留意协商前后持有的对象。

[client/client.go · L219–231](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/client.go#L219-L231)

~~~go
if err = conn.Start(connectCtx); err != nil {
	_ = udp.Close()
	conn.Close(err)
	return fmt.Errorf("lquic client: start handshake: %w", err)
}
conn, err = c.negotiateInitial(connectCtx, socket, conn, cfg)
if err != nil {
	_ = udp.Close()
	if conn != nil {
		conn.Close(err)
	}
	return fmt.Errorf("lquic client: initial negotiation: %w", err)
}
~~~

首轮协商返回之后，还要让套接字读写和连接状态继续推进。沿正常路径跟到这段循环。开始两个 goroutine 并不等于调用成功，真正的返回条件写在 `switch` 里。

[client/client.go · L246–263](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/client.go#L246-L263)

~~~go
_ = socket.SetReadDeadline(time.Time{})
go c.packetLoop(loopCtx, socket, conn)
go c.drive(loopCtx, conn)
deadline := time.NewTimer(time.Until(deadlineOf(connectCtx, c.config.ConnectTimeout)))
defer deadline.Stop()

for {
	switch conn.State() {
	case transport.StateEstablished:
		return nil
	case transport.StateClosing, transport.StateDraining, transport.StateClosed:
		err := conn.Err()
		if err == nil {
			err = errors.New("connection closed during handshake")
		}
		_ = c.Close()
		return fmt.Errorf("lquic client: handshake: %w", err)
	}
~~~

如果看到客户端等待超时，先区分卡在 `negotiateInitial` 前后。前者应核对 Initial 和 Retry 是否来回到达。后者再检查读循环、驱动循环和握手错误。

## 服务端何时可以把连接交给应用

服务端 handleDatagramOn 先依据报文和路由决定是否进入新建分支。地址验证策略可能要求先 Retry。进入建连分支后，内部连接会被注册进 active、routes 及调度器。路由中可能有多个键指向同一个稳定键。

[server/server.go · L399–408](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/server.go#L399-L408)

~~~go
entry = peerConn{sendMu: new(sync.Mutex), conn: conn, addr: cloneUDPAddr(addr), udp: udp}
s.active[stableKey] = entry
if s.scheduler != nil {
	s.scheduler.Attach(conn, stableKey)
}
s.routes[key] = stableKey
s.routes[stableKey] = stableKey
if preferredCID != nil {
	s.routes[string(preferredCID)] = stableKey
}
~~~

设新建时服务端为连接选定稳定键 S，首轮收到的路由键为 D。后续输入既可能用 D 查到 S，也可能直接以 S 命中。两者都应落到同一份 `active[S]`。下面再看注册之后何时必须撤销它。

[server/server.go · L414–432](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/server.go#L414-L432)

~~~go
path := transport.Path{Local: localEndpoint(udp), Remote: addrPort(addr)}
if err := entry.conn.HandleDatagramFrom(data, path, ecn); err != nil {
	entry.conn.Close(err)
}
if isNew {
	// A parseable header alone is insufficient for application admission.
	if !entry.conn.ReceivedInitial() || entry.conn.State() >= transport.StateClosing {
		s.flushPeer(primary, entry)
		s.removeConnection(primary)
		entry.conn.Close(errors.New("lquic server: invalid Initial"))
		return
	}
	select {
	case s.accepted <- acceptResult{conn: entry.conn}:
	default:
		s.removeConnection(primary)
		entry.conn.Close(errors.New("lquic server: accept queue full"))
		return
	}
~~~

只有头部可解析还不够。新连接处理输入后必须满足 ReceivedInitial，且没有进入关闭阶段，否则需要清理。通过这道检查只表示可以排入 accepted 队列，TLS 身份验证的完成时间仍需单独确认。

## 带着 Retry 读测试

<EngineeringFigure kind="connect" />

记录第一次 Initial 的 DCID、Retry 的 SCID 和第二次 Initial 的 DCID。客户端按 Retry 提供的信息切换目标 CID，携带令牌并重新计算 Initial 保护材料。重试前后的 ClientHello 字节可以相同，包头和保护结果会变化。Retry 的地址令牌不能替代证书校验。

用三个符号记住本例。最初客户端选 D，Retry 给出 R，服务端随后为 Initial 选 S。重试后的客户端把目的地改为 R，但最初的 D 仍有用途。对照服务端传输参数，逐项检查原目标、重试来源和后续来源是否被正确带回。

[client/retry_integration_test.go · L61–76](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/retry_integration_test.go#L61-L76)

~~~go
params, ok := conn.PeerTransportParameters()
if !ok {
	t.Fatal("server transport parameters were not received")
}
if !params.HasOriginalDestinationCID || len(params.OriginalDestinationCID) == 0 {
	t.Fatal("server omitted the original_destination_connection_id from Retry")
}
if !params.HasRetrySourceCID || len(params.RetrySourceCID) == 0 {
	t.Fatal("server omitted retry_source_connection_id")
}
if len(params.InitialSourceCID) == 0 || bytes.Equal(params.InitialSourceCID, params.RetrySourceCID) {
	t.Fatalf("server did not issue a fresh initial_source_connection_id after Retry: %x", params.InitialSourceCID)
}
if bytes.Equal(params.OriginalDestinationCID, params.RetrySourceCID) {
	t.Fatal("Retry SCID did not replace the original destination CID")
}
~~~

下方用例对 v1、v2 都启用地址验证。具体断言检查字段存在以及本例选用的 CID 之间的差异。它使用自签名测试证书并跳过证书校验，只用于观察 Retry。需要验证证书链时，回到[可信回环示例](./endpoints)。

## 在 v1 和 v2 下核对 Retry 的三枚 CID {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestAddressValidatedRetryHandshake`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/retry_integration_test.go#L23)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestAddressValidatedRetryHandshake$' ./client
~~~

让程序停在 `AwaitHandshake` 上。此时连接可能已注册，后续的证书消息却还没到齐。下一篇看[乱序 CRYPTO 片段怎样驱动 TLS 状态机](./handshake)。

**核对依据**　[client/client.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/client.go#L126) · [server/server.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/server.go#L214) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L435) · [RFC 9000 §7](https://www.rfc-editor.org/rfc/rfc9000.html#section-7)
