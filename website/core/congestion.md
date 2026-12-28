# NewReno 拥塞控制与在途预算

接收端愿意收 1 MiB，网络未必能一次承受这么多。拥塞窗口 cwnd 约束路径上计入在途的字节，bytes_in_flight 记录已发出、尚未确认或判丢的相应包大小。计入含 PADDING 或会引发确认的包，只有 ACK 而无填充的包不占用这笔预算。

## 算一次 NewReno 的起点

令 M 为最大数据报大小，以字节为单位。RFC 9002 推荐的初始窗口为 `min(10M, max(2M, 14720))`。取 M = 1200，初始值是 12,000 字节。若已有 9,600 字节在途，窗口允许再发 2,400 字节，实际还要看节奏控制、流控和路径限制。

## 按慢启动、恢复与拥塞避免分段计算

发送端在慢启动中按新确认的在途字节增长窗口，前提是有足够数据利用窗口。发现拥塞事件后，示例算法减半并设置慢启动阈值，窗口通常不低于 2M。恢复开始前发送的其他包随后被判丢，不会为同一批损失反复减半。

退出恢复后，拥塞避免按近似 `M × 新确认字节 / cwnd` 增长。取窗口 6000、一次确认 1200，增量约 240 字节。持续拥塞另有持续时间和连续丢失判据，不等于任意一次 PTO。

去[窗口模拟器](../experiments/cwnd)比较多个 RTT 的变化。这里的增长曲线属于 RFC 9002 的示例算法，不代表 CUBIC 或 BBR。

## 三次判丢为何只触发一次减窗

先分清两个动作。确认一个在途包会释放这次发送占用的字节，窗口上限是否增长则由拥塞算法决定。假设窗口为 12000，三个包分别在第 1、2、3 ms 发出，第一次判丢发生在第 80 ms。只看 NewReno，暂不考虑持续拥塞。

在 `internal/recovery/recovery.go` 看 `onCongestionEvent`。`sentAt` 属于被判丢的包，`now` 是发现拥塞的时刻。比较的是发送时间和上一次进入恢复的时间。

[internal/recovery/recovery.go · L591–603](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L591-L603)

~~~go
func (c *Controller) onCongestionEvent(sentAt, now time.Time, flight int) {
	if !c.Congestion.recoveryStart.IsZero() && !sentAt.After(c.Congestion.recoveryStart) {
		return
	}
	mss := maxInt(c.Congestion.MSS, 1200)
	c.Congestion.recoveryStart = now
	c.Congestion.SlowStartThresh = maxInt(c.Congestion.Window/2, saturatingMulInt(2, mss))
	if c.cubic != nil {
		c.Congestion.SlowStartThresh = c.cubic.Reduce(c.Congestion.Window, flight, mss)
	}
	c.Congestion.Window = c.Congestion.SlowStartThresh
	c.avoidanceAckedBytes = 0
}
~~~

首次判丢把 `recoveryStart` 设到 80 ms，窗口和慢启动阈值一起降到 6000。即使另两个包分别到第 85、90 ms 才判丢，它们仍在第 80 ms 前发出，函数会提前返回。若再损失一个第 81 ms 发出的普通包，则可能进入新一轮恢复。

<CoreFigure kind="congestion" />

## 为什么 ACK 一个包之后看不到 240 字节的增长

上面的 240 是近似增长率。快照中 `onCongestionAck` 对 NewReno 使用累计字节数。先排除路径 MTU 探测、发送时受应用限制的包以及恢复开始前的包等，再根据阈值选择增长方式。

[internal/recovery/recovery.go · L552–569](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L552-L569)

~~~go
for _, p := range acked {
	if p.MTUProbe || !p.InFlight || p.Bytes <= 0 || p.AppLimited || (!c.Congestion.recoveryStart.IsZero() && !p.SentAt.After(c.Congestion.recoveryStart)) {
		continue
	}
	if c.Congestion.Window < c.Congestion.SlowStartThresh {
		c.Congestion.Window = saturatingAddInt(c.Congestion.Window, p.Bytes)
	} else if c.cubic != nil {
		cubicAcked = saturatingAddInt(cubicAcked, p.Bytes)
	} else {
		// Accumulate acknowledged bytes and add at most one MSS for
		// each congestion window acknowledged (RFC 9002 Appendix B).
		c.avoidanceAckedBytes = saturatingAddInt(c.avoidanceAckedBytes, p.Bytes)
		if c.Congestion.Window > 0 && c.avoidanceAckedBytes >= c.Congestion.Window {
			inc := c.avoidanceAckedBytes / c.Congestion.Window
			c.avoidanceAckedBytes %= c.Congestion.Window
			c.Congestion.Window = saturatingAddInt(c.Congestion.Window, saturatingMulInt(c.Congestion.MSS, inc))
		}
	}
~~~

假设五个后续包均符合增长条件，各 1200 字节。此时窗口正好等于阈值，走最后的 `else` 分支。

| 新确认个数 | 处理后的 `avoidanceAckedBytes` | 窗口 |
| --- | ---: | ---: |
| 1 | 1200 | 6000 |
| 4 | 4800 | 6000 |
| 5 | 0 | 7200 |

第 5 个确认让累计值达到一个旧窗口，整除得到 1，取余后清零，再增加一个 MSS。若只抓取前四次窗口值，很容易误判实现没有进入拥塞避免。

## 为什么测试要在两个丢包之间插入另一空间的 ACK

持续拥塞关注一段时间内路径是否仍能交付。下面测试让 Handshake 包 0、1 相隔两秒发出，再确认后面的包 2 至 9。两组都判丢两个包且在途归零，差别是中途是否有 Application 包发出并被确认。

[internal/recovery/recovery_test.go · L111–117](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L111-L117)

~~~go
lost := ack(t, c, Handshake, 2, 9, epoch.Add(3*time.Second+10*time.Millisecond), nil)
if len(lost) != 2 || c.BytesInFlight() != 0 {
	t.Fatalf("loss=%+v flight=%d", lost, c.BytesInFlight())
}
if (c.Congestion.Window == 2400) == interrupt {
	t.Fatalf("interrupt=%v cwnd=%d", interrupt, c.Congestion.Window)
}
~~~

把最后的布尔判断反过来读，即 `interrupt=false` 时窗口应降到 2400，`interrupt=true` 时不应落到该下限。测试覆盖四个控制器的这条边界，不能据此推断四者采用同一增长算法。

## 运行跨空间的持续拥塞测试

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestPersistentCongestionAndCrossSpaceDelivery`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L95)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestPersistentCongestionAndCrossSpaceDelivery$' ./internal/recovery
~~~

**核对依据**　[RFC 9002 §7.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.2) · [RFC 9002 §7.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.3) · [RFC 9002 §7.8](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.8) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go)

---

拥塞窗口描述当前路径的承载能力。手机换网后，旧路径的窗口和 RTT 还能直接沿用吗？[跟踪迁移中的路径验证](./migration)。
