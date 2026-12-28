# QUIC 如何在 UDP 上确认、补发和去重？

回到[图片被挡住的那条流](./tcp)。把它放大到 500 字节，分成五段，这次让第三段迟到。对端先收到开头 200 字节和末尾 200 字节。中间 100 字节是丢了，还是走了一条更慢的路径？发送方要决定何时补发，接收方要保证应用最后只读到一份完整的数据。

UDP 提供数据报的发送和接收。QUIC 在端点维护确认、计时、重组和发送预算，应用据此得到可靠流。先把两个编号分开。

## 包号记录发送，偏移定位内容

**包号**（Packet Number，PN）标识一次发送。在同一方向的同一包号空间里，每次发送新包都要使用递增的包号。**流偏移**（Offset）标识这段内容在某一条流上的起点。以下都发生在应用数据包号空间，且只关注 Stream 0。

<BasicFigure kind="recovery" />

| 包号 | 流内字节区间 | 接收端状态 |
| --- | --- | --- |
| 1 | [0, 100) | 收到 |
| 2 | [100, 200) | 收到 |
| 3 | [200, 300) | 未见 |
| 4 | [300, 400) | 收到 |
| 5 | [400, 500) | 收到 |

接收方可以发 ACK，表达已收到包号 **1 到 2、4 到 5**，这里包号范围包含两端。ACK 说的是收到哪些包，不承诺应用已经读完这些字节。为了简洁，此处省略了 ACK 在网络上的差分编码。

## 收到 ACK 就能判丢吗？

先只考虑 [RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1) 的两种判定条件。更大的包号已经得到确认。

1. **包阈值**。推荐初始阈值为 3。最大已确认包号为 5，差值 `5 − 3 = 2`，单靠这个条件还不够。若之后包 6 也被确认，包 3 仍未确认，差值就达到 3。
2. **时间阈值**。推荐基于最近 RTT 和平滑 RTT 的较大值，乘以 9/8，再与计时器粒度取较大值。若前两项分别为 80 ms 和 72 ms，粒度为 1 ms，阈值就是 90 ms。包 3 发出 95 ms 后仍未确认，即使包号差只有 2，也可能判丢。

如果一直得不到新的 ACK，探测超时（PTO）可以触发探测，促使对端回应。**一次 PTO 到期不能直接证明所有在途包都丢了。** 这是检查 [RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2) 时最值得留意的区别。

## 如何补发而不重复交付？

假设包 6 只带 PING，已经被确认，发送方判定包 3 丢失。它可以在新包 7 中放入 Stream 0、偏移 200、长度 100 的 STREAM 帧。原数据也可以拆成更小的片段，重新组合进多个包。

```text
旧包 PN 3     Stream 0   offset 200   length 100
新包 PN 7     Stream 0   offset 200   length 100
```

若包 7 先到，缺口消失，接收方可以交付到偏移 500。迟到的包 3 没有带来新字节。接收端按流偏移去重，发送方也能从 ACK 区分哪次发送得到确认。

这里恢复的是仍需传输的信息。ACK 通常按最新接收状态生成，过期的控制信息可以被更新值取代，DATAGRAM 数据也不会由协议自动补发。可靠流仍可能因连接失败或流重置而中断。

## 读懂两次决定之间的等待

把包 3 发出那一刻记为 0。到第 85 ms，ACK 确认到 5，包 3 仍缺失。按前面的参数，再等 5 ms 就到时间阈值。如果接下来的 5 ms 没有任何新包，谁来提醒发送方再做一次判断？

[internal/recovery/recovery.go · L502–515](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L502-L515)

~~~go
for end < len(d.sent) && d.sent[end].Number <= d.largestAcked {
	p := d.sent[end]
	end++
	if d.largestAcked-p.Number >= 3 || now.Sub(p.SentAt) >= delay {
		lost = append(lost, p)
	} else {
		kept = append(kept, p)
		if !d.lossPending || p.SentAt.Before(d.earliestLoss) {
			d.earliestLoss = p.SentAt
			d.lossPending = true
		}
	}
}
d.consume(end, kept)
~~~

先看循环只走到哪个包，再看两个条件之间的 `||`。对于包 3，包号差是 2、年龄是 85 ms，两个条件都不成立，所以记录留在待确认集合里。代码还记下待检查包的发送时刻，据此可以算出下一次检查时间。如果第 87 ms 收到确认包 6 的 ACK，包号差达到 3，即使时间条件仍不满足，也能立即走另一条分支。

用一个不依赖网络速度的单元测试把“没有新 ACK”这条路走完。

```sh
go test -count=1 -v -run '^TestLossAlarmPreemptsPTO$' ./internal/recovery
```

[internal/recovery/recovery_test.go · L304–319](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L304-L319)

~~~go
send(t, c, Initial, 0, epoch, NotECT)
send(t, c, Application, 0, epoch.Add(time.Second), NotECT)
send(t, c, Application, 1, epoch.Add(time.Second), NotECT)
now := epoch.Add(time.Second + 100*time.Millisecond)
ack(t, c, Application, 1, 1, now, nil)
if _, probe := c.OnLossDetectionTimeout(Initial, now); probe {
	t.Fatal("PTO took precedence over loss alarm")
}
alarm := c.LossTime(Application)
if want := epoch.Add(time.Second + 112500*time.Microsecond); !alarm.Equal(want) {
	t.Fatalf("alarm=%s want=%s", alarm, want)
}
lost, probe := c.OnLossDetectionTimeout(Application, alarm)
if probe || len(lost) != 1 || lost[0].Number != 0 {
	t.Fatal(probe, lost)
}
~~~

测试把数字缩到两个应用数据包。它们同时发出，100 ms 后确认包 1，包 0 与它只差 1。用新样本算出 `100 × 9 / 8 = 112.5 ms`。这是从发包起算的总时长，所以此时还需等待 12.5 ms。看最后的断言，超时处理给出丢失的包 0，同时没有要求发 PTO 探测。两类事件可以共享定时器，触发的动作不同。

## 实验：让本机代理主动丢包

```sh
go test -count=1 -v -run '^TestUDPLossReorderingAndKeyUpdate$' .
```

查看 [loss_integration_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/loss_integration_test.go#L53)。代理丢掉第一个客户端 Initial，再丢掉三个较大的 1-RTT 包，制造两次乱序和一次重复。测试校验 450,000 字节的重组、密钥更新和反向传输。

注意 `count` 是代理观察到的合格数据包计数，不能直接当作 QUIC 包号。`PASS` 表示收发结果和统计断言通过，无法仅凭这一行确定每个包的具体判丢原因。要继续追踪，可以从 [detectLost](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L492) 看起。

::: details 自测 · 原包 3 在补发包 7 之前到达，会不会读到两份中间内容？
不会。两包填入相同的流偏移区间，先到的一份补齐缺口。之后的重复数据不会再次向应用交付。
:::

**讨论题**　如果 ACK 本身丢了，发送方能否只凭一次超时区分“数据丢失”和“确认丢失”？

如果一条消息过时就没有用了，每次都得可靠重传吗？去[同一连接上的两次回显](./echo)，看应用如何在数据报和流之间选择。
