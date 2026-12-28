# LQUIC 架构与双端驱动循环

[关闭连接](../core/close)时，即使应用已停止写入，连接仍可能需要处理截止时间。谁让定时器继续走？从这里开始沿一条连接读 LQUIC，先看能独立于网络运行的部分。

假设应用已经写入一段数据，过了一秒，对端仍读不到。你会先看 UDP、握手、丢包，还是流缓冲？直接在四处加日志很难判断先后。先把网络换成两个 Go 对象间的函数调用，弄清一个连接在没有套接字时怎样前进，就能按边界缩小问题。

本部分以提交 `f22c3da` 为准。这个版本的 go.mod 声明模块名 `LQUIC`，内部包引用形如 `LQUIC/internal/transport`。请在[固定快照](../basics/why#第一次运行-lquic)阅读。后来分支的模块路径、收包并发模型和观测接口可能不同。

## 先找到谁在驱动时间

[connection.go · L66–79](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/connection.go#L66-L79)

~~~go
// NewConnection creates a QUIC connection for a caller-owned packet loop.
// It opens no socket and starts no timer. Set TLSConfig with a common ALPN,
// the local and peer connection IDs, and the client's Initial destination
// connection ID on both endpoints. Configure stream credit explicitly.
//
// Call Start once, pass incoming UDP payloads to HandleDatagram and regularly
// call OnTimer even without input. DrainDatagrams transfers pending packets to
// the caller for transmission. Use HandleDatagramFrom and DrainPathDatagrams
// instead when tracking addresses or ECN. Keep driving the loop while using
// blocking stream methods or awaiting a handshake. The client and server
// packages provide managed UDP endpoints for applications that prefer them.
func NewConnection(config ConnConfig) (*Conn, error) {
	return transport.NewConnection(config)
}
~~~

根包的 NewConnection 把参数交给 transport。调用方如果自己接管 UDP，就必须把输入、输出和时钟都接好。另一路是 client 和 server 包，它们管理套接字并驱动连接。两种入口最终都围绕内部 Connection 协作。

<EngineeringFigure kind="architecture" />

## 拆开最小的双端循环

打开本页末尾的 `TestPublicConnectionPacketLoop`。它在同一个进程创建两端。下面选取不带地址的路径。`from` 和 `to` 只在这次转交时代表发送方和接收方，下一次就会交换角色。

[connection_test.go · L112–125](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/connection_test.go#L112-L125)

~~~go
transfer := func(from, to *lquic.Conn, route lquic.Path) int {
	t.Helper()
	if err := from.OnTimer(time.Now()); err != nil {
		t.Fatal(err)
	}
	if !tc.withPath {
		packets := from.DrainDatagrams()
		for _, p := range packets {
			if err := to.HandleDatagram(p); err != nil {
				t.Fatal(err)
			}
		}
		return len(packets)
	}
~~~

1. `OnTimer` 给发送方一次根据当前时间工作的机会。即使这轮没有新输入，也可能产生待发数据。
2. `DrainDatagrams` 把已经排好的数据报交给调用方。此处每个 `p` 是一份 UDP 载荷，一个载荷里可以有多个 QUIC 包。
3. `HandleDatagram` 把同一串字节交给接收方。接收方可能产生响应，响应仍在它自己的输出中，必须再次交换方向才能送达。

这样就能解释一个常见的停顿。若驱动两端的唯一 goroutine 在第一个方向执行完后调用阻塞式读取，等待中的响应就没有机会通过第二个方向返回。看外层如何避免这个问题。

[connection_test.go · L138–153](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/connection_test.go#L138-L153)

~~~go
pump := func() {
	t.Helper()
	for n := 0; n < 128; n++ {
		sent := transfer(client, server, lquic.Path{Local: clientAddr, Remote: serverAddr})
		sent += transfer(server, client, lquic.Path{Local: serverAddr, Remote: clientAddr})
		if sent == 0 {
			return
		}
	}
	t.Fatal("packet loop did not become idle")
}
pump()
for _, c := range []*lquic.Conn{client, server} {
	if c.State() != lquic.StateEstablished || !c.HandshakeConfirmed() || c.Version() != tc.wireVersion {
		t.Fatalf("handshake state=%v confirmed=%t version=%x err=%v", c.State(), c.HandshakeConfirmed(), c.Version(), c.Err())
	}
~~~

一次迭代先去后回。`sent == 0` 只能说明这一轮没有输出，所以 `pump` 返回后还会分别检查状态、握手确认和版本。128 是这个测试避免无限循环的上限。真正的端点在暂时静默时仍要等待下一次数据报或截止时间。

## 带着一条数据读后面的源码

- 想知道第一包如何到达正确的连接，从[启动双端](./endpoints)进入 [UDP 分发](./udp)，再沿[包头和解密](./parse)找到握手输入。
- 想知道为什么已经能收包却还不能发业务数据，分开跟踪[连接准入](./connect)与 [TLS 事件](./handshake)。
- 想知道应用写入的 EF 去了哪里，跟踪[开流名额](./opening)、[偏移的预留](./queue)、[装包与发送记录](./packing)、[确认区间](./ack)、[判丢后重发](./retransmit)与[读取位置](./reassembly)。最后用[时钟](./timers)和[并发预算](./concurrency)检查无新包和多流同时活动的情况。

## 用状态归属缩小搜索范围

| 问题 | 首先看 | 关键状态 |
| --- | --- | --- |
| 包头有多长 | internal/wire | 首字节、版本、CID、Length |
| 能否读取此包 | internal/packetprotection 和 transport | 保护级别、密钥、最大包号 |
| 哪些内容还在路上 | internal/recovery | 已发送记录、ACK、计时器 |
| 应用现在能读多少 | internal/streams | 连续区间、readOffset、最终大小 |

在下方测试里找出一端的输出交给另一端输入的位置。若删除驱动定时器的路径，顺利往返仍可能成功，但没有新输入时延迟 ACK 或探测就可能停住。用例通过说明公开接口能驱动此情景，并未覆盖所有 UDP 端点的工作方式。

## 验证不依赖套接字的双端循环 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestPublicConnectionPacketLoop`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/connection_test.go#L44)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestPublicConnectionPacketLoop$' .
~~~

现在能在两个 Go 对象之间转交数据报了。如果把测试里的 `transfer` 换成实际网络，谁监听 UDP、谁驱动另一端？用[回环回显测试](./endpoints)把这两件事接回去。

**核对依据**　[go.mod](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/go.mod) · [lquic.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/lquic.go) · [connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/connection.go) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L223)
