# Initial、Handshake、0-RTT 与 1-RTT

加密级别回答“用哪套密钥读写”，包号空间回答“在哪本账上确认”。分开这两个问题，就能解释为什么 0-RTT 包从来不在 0-RTT 包里得到确认。

| 包类型 | 发送方向 | 空间 | 可携带的例子 |
| --- | --- | --- | --- |
| Initial | 双向 | Initial | CRYPTO、ACK |
| Handshake | 双向 | Handshake | CRYPTO、ACK |
| 0-RTT | 客户端到服务端 | Application Data | STREAM，禁止 ACK 和 CRYPTO |
| 1-RTT | 双向 | Application Data | STREAM、ACK、握手后的 CRYPTO |

## 恢复成功不保证接受早期数据

曾经建立过连接的客户端可用会话恢复材料并记住部分传输参数，尝试提前发请求。服务端可以恢复会话但拒绝早期数据。客户端要用本次认证得到的限制重新判断还能发送多少。

假设早期数据用 PN 0 和 1 发送，随后客户端改用 1-RTT。即使服务器拒绝了早期数据，也不能在同一空间从 PN 0 重新开始。如果接受，服务端通过 1-RTT ACK 确认早期包。

<CoreFigure kind="levels" />

## 哪些请求适合提前发

想象一个“领取一次奖励”的请求。客户端认为自己只发了一次，网络上的早期数据却可能被重放。判断依据是应用能否安全重复执行以及部署如何去重，不能只凭方法名决策。

下方测试刻意让新窗口变小。阅读时区分保存的业务字节、旧包号、此前假设的额度。回退时可复用字节，需要重新分片、重新计费并用新包号发送。

## 四个加密级别为何只要三组编号

同一个发送者可以同时拥有 Initial PN 0、Handshake PN 0 和 0-RTT PN 0。接收方根据承载 ACK 的包选择空间，ACK 帧内没有“这是什么级别”的额外字段。若再允许 1-RTT 从 0 开始，一份 1-RTT ACK 就可能对应两次不同的发送。两种应用数据必须共同递增编号。

在 `internal/transport/connection.go` 找 `levelSpace`。把表中四个级别按行代入，得到 `0, 1, 2, 2`。前面的例子中，若没跳号，客户端第一个 1-RTT 包取 PN 2。服务端发 ACK 的包号来自服务端自己的计数器。

[internal/transport/connection.go · L2463–2472](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2463-L2472)

~~~go
func levelSpace(l tlsquic.EncryptionLevel) int {
	switch l {
	case tlsquic.LevelInitial:
		return 0
	case tlsquic.LevelHandshake:
		return 1
	default:
		return 2
	}
}
~~~

## 拒绝 0-RTT 后，能从零开始的是什么

在 `zero_rtt_test.go` 中，两轮连接共用票据密钥和客户端会话缓存。第二轮服务端把连接额度改成 8192，客户端发起的双向流每条初始额度改成 4096。客户端提交 `"replay-safe"` 重复 3800 次，共 41800 字节。即使连接额度尚有余量，这一条流也必须等到更新额度后才能越过偏移 4096。

[zero_rtt_test.go · L236–244](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/zero_rtt_test.go#L236-L244)

~~~go
cache := &observedSessionCache{cache: tls.NewLRUClientSessionCache(4), puts: make(chan struct{}, 4)}
tlsConfig := &tls.Config{Certificates: []tls.Certificate{testCertificate(t)}, SessionTicketKey: [32]byte{23}}
data := bytes.Repeat([]byte("replay-safe"), 3800)
for i := range 2 {
	config := &lquic.QUICConfig{}
	if i > 0 {
		config.InitialMaxData = 8192
		config.InitialMaxStreamDataBidiRemote = 4096
	}
~~~

若服务端接受早期数据，就必须兑现客户端有权沿用的相关限制。LQUIC 在 `pumpTLSLocked` 的 `RejectedEarlyData` 分支撤销试发结果。注意 `earlyFrames`、`earlyIndex` 和 `streamManager` 都有改动，提交给库的请求字节仍可供后续读取。

[internal/transport/connection.go · L1314–1328](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1314-L1328)

~~~go
case tlsquic.RejectedEarlyData:
	c.recovery.RejectEarlyData()
	// No public stream can be opened before the handshake completes. Remove
	// the speculative send credit and rebuild the submitted streams under
	// the authenticated limits, even when the new limits are lower.
	c.pending = slices.DeleteFunc(c.pending, func(q queuedFrame) bool { return q.level == tlsquic.LevelEarly })
	c.discardLevelLocked(tlsquic.LevelEarly)
	c.earlyRejected = true
	c.earlyFrames = nil
	c.earlyIndex = 0
	c.openedLocalBidi, c.nextLocalBidiID = 0, 0
	c.streamManager = streams.NewManager(c.cfg.Streams)
	if c.hasPeerTP && c.authenticatedParams {
		c.streamManager.UpdateSendLimits(c.peerTP.InitialMaxData, 0)
	}
~~~

这里重置的 `nextLocalBidiID` 是流编号。清理试发流和旧额度，才能在新窗口下从首条流开始重新分配。接下来 `flushLocked` 看到连接已建立、仍有请求待处理，就改用应用密钥排队。

[internal/transport/connection.go · L1462–1466](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1462-L1466)

~~~go
if c.state == StateEstablished && c.earlyIndex < c.earlyCount {
	if err := c.queueSubmittedLocked(tlsquic.LevelApplication); err != nil {
		return err
	}
}
~~~

**如何区分“回退成功”和“早期发送成功”？** 读测试末尾的三个条件。`DidResume` 为真说明恢复成功，`Used0RTT()` 为假说明未采用早期数据，服务端读出的内容须逐字节相同且 `WasEarlyData()` 为假。只核对长度会漏掉分片重排，只检查握手成功则会漏掉流量控制卡死。测试没有检查线上每个 PN，编号规则要结合上面的空间映射和 RFC 判断。

## 复现缩小窗口后的 0-RTT 回退

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestZeroRTTRejectedWithSmallerWindows`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/zero_rtt_test.go#L233)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestZeroRTTRejectedWithSmallerWindows$' .
~~~

**核对依据**　[RFC 9000 §12.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.3) · [RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4) · [RFC 9001 §4.6](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6) · [RFC 9001 §9.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-9.2) · [zero_rtt_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/zero_rtt_test.go)

---

现在已经选对 ACK 要查询的包号空间。若这个空间里出现好几处缺口，一帧要怎样表示？[从包号集合编码 ACK Range](./ack)。
