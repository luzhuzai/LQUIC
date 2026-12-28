# 定时器如何区分判丢、探测和写入

[重组器](./reassembly)被卡在偏移 4 时，补齐 EF 的新包可能由发送方的时钟触发。即使接收方什么都没再发，协议栈也必须能前进。

如果主循环只在收到 UDP 时调用协议栈，最后一个请求包丢失后，两端都有可能永远等不到下一条输入。另一方面，应用不断写入也不能让恢复计时器一直排不到执行机会。

## 合并多个截止时间

nextDeadlineLocked 在非零候选时间中取最早值。连接进入 closing 后重点关注关闭截止时间与限速重发。正常连接还要考虑空闲超时、旧密钥保留、路径验证、确认和恢复等事件。

[internal/transport/scheduler.go · L248–266](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/scheduler.go#L248-L266)

~~~go
// RunDue services application work without invoking recovery prematurely.
func (c *Connection) RunDue(now time.Time) error {
	c.mu.Lock()
	if at := c.nextDeadlineLocked(); !at.IsZero() && !now.Before(at) {
		if c.perf != nil {
			c.perf.AlarmDelay.record(now.Sub(at))
		}
		c.mu.Unlock()
		return c.OnTimer(now)
	}
	defer c.mu.Unlock()
	c.driving = true
	defer func() { c.driving = false }()
	err := c.flushLocked()
	if len(c.pending) < maxPending {
		c.signalActivityLocked()
	}
	return err
}
~~~

RunDue 发现到期就释放连接锁再调用 OnTimer。未到期也可能有应用写入要刷新，走 flushLocked。把每次写入当作超时，会过早驱动恢复。只处理写入又可能错过真正的期限。

## 90 ms 的定时器为什么没有发 PTO 探测

在[六包回放](./retransmit)中，80 ms 收到 ACK 后，待判定的 PN 3 发于 0 ms，对应的时间阈值为 90 ms。假如没有任何新输入，判断时间阈值的代码必须有另一个入口。这个入口由 `OnTimer` 调用。先读恢复层的返回值约定。

[internal/recovery/recovery.go · L721–731](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L721-L731)

~~~go
func (c *Controller) OnLossDetectionTimeout(space Space, now time.Time) (lost []SentPacket, pto bool) {
	d := c.state(space)
	if d == nil {
		return nil, false
	}
	if lossAt := c.LossTime(space); !lossAt.IsZero() && !now.Before(lossAt) {
		lost = c.detectLost(space, d, now, c.BytesInFlight())
		if len(lost) != 0 {
			return lost, false
		}
	}
~~~

90 ms 时 `!now.Before(lossAt)` 成立，包括恰好相等的情形。`detectLost` 返回 PN 3，所以结果是一个非空列表和 `false`。如果把所有定时器唤醒都算作 PTO，就会在这里多记一次探测。往下看，只有真正选中探测期限的分支才推进 PTO 计数。

[internal/recovery/recovery.go · L737–746](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L737-L746)

~~~go
selected, deadline := c.LossAlarm()
if !c.LossTime(selected).IsZero() {
	return nil, false
}
if selected == space && !deadline.IsZero() && !now.Before(deadline) {
	c.lastTimeout = now
	c.OnPTO(space)
	return nil, true
}
return nil, false
~~~

把这两个返回值带回连接层。对普通判丢记录重排帧，探测则单独调用 `sendPTOProbeLocked`。两个分支之后还会调用 `flushLocked` 刷新队列。

[internal/transport/connection.go · L694–705](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L694-L705)

~~~go
for _, packet := range lost {
	if packet.MTUProbe {
		continue
	}
	c.stats.LostPackets++
	c.requeueLocked(space, packet.Frames)
}
if probe {
	if err := c.sendPTOProbeLocked(space); err != nil && !errors.Is(err, errAmplificationBlocked) {
		return err
	}
}
~~~

为什么回放中定时器前后都显示 48 B 在途？原来是 3 和 6，返回时已换成 6 和 7。一次 `OnTimer` 内就做完了判丢、重排和发送。只对比在途字节总量会漏掉这次传输。

<EngineeringFigure kind="timers" />

## 在纸上模拟一次唤醒

延迟 ACK 还剩 4 ms，恢复事件还剩 20 ms，第 1 ms 有新写入。此时可以尝试发数据并附带 ACK。若 ACK 已经发出，先前的 4 ms 事件就需要重新计算。若没发出，不能因为处理过写入就把它忘掉。

读测试时寻找“持续可写”和“到期任务仍推进”两个条件。真实系统还会有调度延迟，deadline 是应当处理的时刻，无法保证微秒级准时执行。

## 一个已经到期的任务和一个忙于写的任务

[internal/transport/scheduler_test.go · L158–174](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/scheduler_test.go#L158-L174)

~~~go
a, b := bareConnectionForCloseTest(), bareConnectionForCloseTest()
s.Attach(a, "timer")
s.Next(time.Now())
a.pacingDue = time.Now().Add(-time.Millisecond)
s.Rearm(a)
s.Attach(b, "busy")
if first, _, _ := s.Next(time.Now()); first != a {
	t.Fatal("expired alarm starved by a later write")
}
b.state = StateDraining
b.closeDeadline = time.Now().Add(time.Hour)
b.more = true
s.Next(time.Now())
s.Rearm(b)
if got, _, timer := s.Next(time.Now()); got != nil || timer == nil {
	t.Fatal("stale write budget spins during draining")
}
~~~

测试先把 a 的 pacing 截止时间设为过去，再加入 b，下一次选择必须先返回 a。第二个断言反过来防止过度调度。b 已在 draining，过期的写预算 `more=true` 不应使它被立即反复选中。此时应得到空任务和一个等待用的定时器。前者防饥饿，后者防空转。

## 验证忙写不会饿死定时器，关闭后不会空转 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestBusyWriterDoesNotStarveTimers`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/scheduler_test.go#L155)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestBusyWriterDoesNotStarveTimers$' ./internal/transport
~~~

把定时器、UDP 输入和应用写入放在一起，多个执行路径都可能触碰连接状态。下一步沿[接收通道与跨流预算](./concurrency)核对交接点。

**核对依据**　[internal/transport/scheduler.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/scheduler.go#L176) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L622) · [server/packet_loop.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go#L40) · [RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2)
