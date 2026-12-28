# QUIC 握手模拟器，密钥何时可用？

[前一部分](../http3/drain)讲了服务端怎样停止接收新请求。这一部分回到一次连接的起点，把握手、收包、确认和恢复拆成可以反复试验的步骤。

**目标**　解释服务端为什么能把两种不同保护级别的消息放在同一轮回复里。这里演示无丢包、无 Retry、无早期数据的首次证书握手。每一行是一组逻辑消息，播放时间不代表真实 RTT。

<ProtocolFigure kind="handshake" />

## 在三个位置停下

1. 单击 ServerHello。此时握手密钥可以从密钥交换结果导出。客户端还需要验证服务端后续发来的证书和 Finished。
2. 移到客户端 Finished。比较两端视角。客户端可以在这一程发送受 1-RTT 保护的业务数据。服务端要先验证它收到的 Finished 才能确认握手。
3. 选中 HANDSHAKE_DONE。它出现在 QUIC 的 1-RTT 包里，属于 QUIC 帧。它与 TLS 的 Finished 消息有不同的编码和触发时刻。

## 改变条件，再推演一遍

如果把图中第三行的证书消息拆成两包并丢掉较早的一包，接收方即使有密钥也不能把有缺口的 CRYPTO 字节顺序交给 TLS。若服务端要求 Retry，则在本图首轮后还要加入 Retry 和带令牌的新 Initial。图中没有模拟这些分支，也没有调用浏览器的网络接口。

对照[源码状态机](../source/handshake)找出本地 TLS 完成事件与生成 HANDSHAKE_DONE 的两处处理。

## 把动画中的箭头换成 Go 事件

一个方向上能够解密对端消息，取决于对应级别的读密钥。一条箭头上标注了 Handshake，并不意味着双方都已经建立连接。先找图中客户端处理 ServerHello 后，接收下一批密文所需的状态。

[internal/transport/connection.go · L1156–1169](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1156-L1169)

~~~go
func (c *Connection) pumpTLSLocked() error {
	for i := 0; i < 256; i++ {
		e := c.tls.NextEvent()
		switch e.Kind {
		case tlsquic.NoEvent:
			return nil
		case tlsquic.ReadKeys:
			if e.Err != nil {
				return e.Err
			}
			c.keysRead[e.Level] = e.Keys
			if e.Keys.CipherSuite() == packetprotection.TLSChaCha20Poly1305SHA256 {
				c.chachaUsed = true
			}
~~~

在 `c.keysRead[e.Level] = e.Keys` 这一行观察 `e.Level`。读密钥进入对应槽位，另一级别的密钥仍可存在。再把断点放到下段，在服务端验证客户端 Finished 后观察新出现的队列项。

[internal/transport/connection.go · L1293–1299](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1293-L1299)

~~~go
if c.cfg.Role == Server && !c.handshakeDoneSent {
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.HandshakeDoneFrame{}})
	c.handshakeDoneSent = true
	c.handshakeConfirmed = true
	c.recovery.SetHandshakeConfirmed()
	c.recovery.SetPeerAddressValidated()
	c.discardLevelLocked(tlsquic.LevelHandshake)
~~~

这里操作顺序很重要。通知帧进入队列之后，服务端就可以更新自己的确认状态，不需要先等客户端收到通知。试着在动画末行到达前暂停，分别记下“服务端已排队”和“客户端已处理”。哪怕两端都已经能发应用数据，这两个事件仍可能相隔一次传输。

下方回环测试适合验证最终互通。要观察中间时刻，用[无套接字的双向循环](../source/architecture)，在 `transfer(server, client, ...)` 前后检查两个端点的 `HandshakeConfirmed()`。

## 验证双端握手与流收发 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestQUICStreamRoundTrip`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/integration_test.go#L23)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestQUICStreamRoundTrip$' .
~~~

**核对依据**　[RFC 9001 §4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1) · [RFC 9001 §4.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.2) · [RFC 9001 §5](https://www.rfc-editor.org/rfc/rfc9001.html#section-5) · [internal/tlsquic/conn.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/tlsquic/conn.go)

第一条箭头上的 Initial 真正写进报文是什么样子？接下来[从十六进制里找包号起点](./parser)。
