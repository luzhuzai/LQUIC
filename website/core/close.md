# 连接关闭、限速重发与静默排空

发送最后一个 STREAM 帧时设置 FIN，只说明这条流的这个方向不会再有新字节。若紧接着关闭整个连接，排队中的数据可能没有机会抵达。需要确认业务完成时，应先完成应用层交互。

## 收到关闭包以后

假设 A 发出 CONNECTION_CLOSE，B 收到后进入 draining。A 处于 closing，收到其他包时可以受限地再发送关闭信息，避免产生无限响应。B 一旦进入 draining 就不再发送任何包。A 若也收到了对端关闭信息，可以进入 draining。

| 状态 | 对迟到业务包的处理 | 仍需保留的理由 |
| --- | --- | --- |
| closing | 不再正常交付，可限速重发关闭信息 | 最初关闭包可能丢失 |
| draining | 静默丢弃 | 防止迟到包触发新连接或重置 |

规范建议这两个阶段各自适用的保留时间至少是当前 PTO 的三倍。若 PTO 为 200 ms，按三倍策略需保留 600 ms。这不是要求两端各自顺序等待两段 600 ms。

## 没看到 CONNECTION_CLOSE 怎么办？

空闲超时可以静默结束。双方有非零 max_idle_timeout 时取较小者，一端为零则看另一端，双方都为零表示禁用。实现还需保证有效超时至少留出三倍 PTO。

无状态重置用于端点已没有连接状态等情况。对端依据先前取得的令牌识别它，不能把任意解密失败当成无状态重置。对照测试中的本地关闭截止时间与对端关闭后的静默行为。

## 一次关闭为什么会丢掉尚未发送的字节

设应用刚把响应最后一段交给传输层，因拥塞窗口已满，STREAM 还在 `pending` 里。应用随即发起连接关闭。此时“写入成功”“包已发出”“对端已处理响应”之间至少隔着发送调度和对端处理两步。即使包得到了 ACK，也只说明传输层收到它。

在 `internal/transport/close.go` 的 `initiateCloseLocked` 找队列赋值。这里会通知本地等待者、终止流读取、保存关闭帧和写密钥级别，并取一次当前 PTO 的快照。

[internal/transport/close.go · L69–84](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/close.go#L69-L84)

~~~go
c.closeErr = err
c.state = StateClosing
if c.closed != nil {
	c.closeOnce.Do(func() { close(c.closed) })
}
if c.streamManager != nil {
	c.streamManager.AbortReads()
}
c.closeFrame = &frame
c.closeLevel = level
c.closePTO = c.currentPTO()
c.closeDeadline = time.Now().Add(multiplyDuration(c.closePTO, 3))
c.pending = []queuedFrame{{level: level, frame: frame}}
for i := range c.spaces {
	c.spaces[i].ackPending = false
}
~~~

关键在 `c.pending = []queuedFrame{...}`。整个切片被替换，原来的 STREAM 不再等待下一轮发送，各包号空间的待发 ACK 标志也被清除。这解释了为什么业务若需要确认对端处理完毕，就要在关闭前等到应用层响应。

## 把时钟拨到第 199、200 和 350 ms

假设在零时刻开始关闭，首个关闭包也在此时发出，`closePTO=200 ms`。在 `maybeResendCloseLocked` 里，间隔太短、已离开 closing 或队列中已有关闭帧时都会提前返回。

[internal/transport/close.go · L145–155](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/close.go#L145-L155)

~~~go
func (c *Connection) maybeResendCloseLocked(now time.Time) {
	if c.state != StateClosing || c.closeFrame == nil || !c.lastCloseSent.IsZero() && now.Sub(c.lastCloseSent) < c.closePTO {
		return
	}
	for _, q := range c.pending {
		if _, ok := q.frame.(wire.ConnectionCloseFrame); ok {
			return
		}
	}
	c.pending = append(c.pending, queuedFrame{level: c.closeLevel, frame: *c.closeFrame})
}
~~~

若第 199 ms 调用这段逻辑，不会再排队。第 200 ms 再调用且队列为空，才允许放入一帧。此判断限制重发频率，本身不会启动一个无限周期发送的任务。

若第 350 ms 收到对端关闭，`enterDrainingLocked` 在修改状态前记下 `wasClosing`。之后既要撤掉准备重发的帧，也要丢弃已组装尚未交出的数据报。

[internal/transport/close.go · L169–178](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/close.go#L169-L178)

~~~go
c.closeFrame = nil
c.pending = nil
c.out = nil
// When a peer close arrives while we are already closing, RFC 9000 keeps
// the original closing-period end time; draining only suppresses further
// transmissions. A peer close received during an ordinary connection
// starts a fresh three-PTO draining period.
if !wasClosing || c.closeDeadline.IsZero() {
	c.closeDeadline = now.Add(multiplyDuration(c.currentPTO(), 3))
}
~~~

原来的截止时间仍是第 600 ms，只需再静默 250 ms。另一个端点如果之前仍正常运行，在第 350 ms 首次进入 draining，且当前 PTO 同为 200 ms，截止时间才是第 950 ms。

<CoreFigure kind="close" />

## 分别检查重发频率和排空期限

下面的主用例模拟首次关闭包离开队列，在到期时直接调用 `OnTimer`，检查状态变成 `StateClosed`。同文件另外两条测试分别验证重发边界和静默排空。运行时不需要真的等待三倍 PTO。

~~~sh
go test -count=1 -v -run '^(TestClosingRetransmitsCloseAfterPTO|TestPeerCloseEntersSilentDraining)$' ./internal/transport
~~~

第二条用例在 draining 时输入单个字节的无效数据，检查 `HandleDatagram` 返回空错误，并核对截止前一毫秒与恰好到期的状态。这比单看应用的关闭通知更能判断传输状态何时真正结束。

## 验证本地关闭的三倍 PTO 截止时间

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestLocalCloseRemainsClosingForThreePTOs`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/close_test.go#L21)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestLocalCloseRemainsClosingForThreePTOs$' ./internal/transport
~~~

**核对依据**　[RFC 9000 §10.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.1) · [RFC 9000 §10.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.2) · [RFC 9000 §10.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-10.3) · [internal/transport/close.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/close.go)

---

关闭期限、ACK 调度和丢包检测都需要时钟，写入和收包又会随时产生响应。谁把这些入口接在一起？[进入第三部分，运行双端驱动循环](../source/architecture)。
