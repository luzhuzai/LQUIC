# RTT 的采样、延迟修正与平滑

发送端只用自己的时钟做差。ACK 的最大确认包号必须是新确认的，而且该 ACK 至少新确认了一个会引发确认的包。取最大确认包的发送时间，计算 `latest_rtt = 收到 ACK 的时刻 − 发送时刻`。这两个条件不能简化为“任意收到一个 ACK”。

## 从两个样本推导平滑值和波动估计

第一次样本 80 ms，初始化 min_rtt 和 smoothed_rtt 为 80 ms，rttvar 为 40 ms。第一次不扣 ACK Delay。第二次是握手确认后的应用数据，原始样本 106 ms，对端报告延迟 10 ms，约定的 max_ack_delay 为 25 ms。

| 量 | 更新计算 | 结果 |
| --- | --- | --- |
| min_rtt | min(80, 106) | 80 ms |
| adjusted_rtt | 106 − 10，仍不小于 80 | 96 ms |
| smoothed_rtt | (7 × 80 + 96) / 8 | 82 ms |
| rttvar | (3 × 40 + abs(82 − 96)) / 4 | 33.5 ms |

表中按 RFC 9002 §5.3 和此快照的更新顺序，偏差使用刚得到的 82。rttvar 虽然名中有 var，这里是平滑绝对偏差，单位仍是时间。

<CoreFigure kind="rtt" />

## 延迟字段不能照单全减

ACK Delay 在线上按指数缩放，字段值 1250、指数 3 表示 10,000 微秒。Initial 和 Handshake 忽略这项延迟。握手确认后报告值先受上限约束。如果原始样本换成 84 ms，扣去 10 会跌破 80，这次就用完整的 84。min_rtt 始终以未经修正的样本更新。

接着把本页算出的 82 和 33.5 代入 [PTO](./pto)，观察为什么网络波动也会影响等待时间。

## 最大包号与触发 ACK 的包可以不同

为什么要检查两个条件？接收端上报的 ACK Delay 针对 ACK 帧里最大的包号，选错发送时刻就会把两个包的发送间隔一起算进 RTT。另一方面，只有不要求应答的包得到确认时，对端可能只是很久以后顺带发了一份 ACK。恢复器要避免拿这种等待估计路径延迟。

先读 `internal/recovery/recovery_test.go` 给出的时间线。测试用固定起点 `epoch` 模拟时间，`send` 发会引发 ACK 的包，PN 2 则直接构造，`AckEliciting` 默认为假。

[internal/recovery/recovery_test.go · L55–67](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L55-L67)

~~~go
send(t, c, Application, 0, epoch, NotECT)
send(t, c, Application, 1, epoch.Add(3*time.Millisecond), NotECT)
if err := c.OnPacketSent(Application, SentPacket{Number: 2, SentAt: epoch.Add(6 * time.Millisecond), Bytes: 30}); err != nil {
	t.Fatal(err)
}
ack(t, c, Application, 1, 2, epoch.Add(106*time.Millisecond), nil)
if c.RTT.Latest != 100*time.Millisecond {
	t.Fatalf("ACK-only largest RTT = %v", c.RTT.Latest)
}
ack(t, c, Application, 0, 2, epoch.Add(109*time.Millisecond), nil)
if c.RTT.Latest != 100*time.Millisecond {
	t.Fatal("resampled already acknowledged largest packet")
}
~~~

第一次 ACK 覆盖 [1,2]。PN 1 满足触发条件，PN 2 提供时间戳，因此样本取 `106−6=100 ms`。若选 PN 1，会误算成 103 ms。第二次 ACK 覆盖 [0,2]，虽然 PN 0 刚得到确认，最大包 2 已被处理过，不能再取 `109−6`，也不能改用 `109−0`。

## 从确认列表走进平滑器

`internal/recovery/recovery.go` 的 `AppendAcknowledged` 通过局部函数 `noteAck` 收集新确认信息。它遍历在途包，也检查 `d.auxiliary` 中保留的纯 ACK 包等记录。条件分别写入 `hasAckElicitingAck` 和 `largestSentAt`，这正是第一份 ACK 可以采样的原因。第二次再查时已经没有 PN 2 的记录，时间戳保持零值。

[internal/recovery/recovery.go · L407–411](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L407-L411)

~~~go
var sample time.Duration
if hasAckElicitingAck && !largestSentAt.IsZero() && !now.Before(largestSentAt) {
	sample = now.Sub(largestSentAt)
	c.updateRTT(sample, ackDelay, space == Application)
}
~~~

再看 `updateRTT`。原始样本先记到 `Latest`。下面的 `sample-Min` 是本次最多可能扣掉的量，当它不够时会跳过扣减。`weightedDuration` 的前两对参数分别是旧值及权重、新值及权重，最后一个参数是分母。

[internal/recovery/recovery.go · L460–475](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L460-L475)

~~~go
		if c.handshakeConfirmed && ackDelay > c.maxAckDelay {
			ackDelay = c.maxAckDelay
		}
		// Equivalent to sample >= min_rtt + ack_delay without risking
		// overflow in the addition.
		if sample >= c.RTT.Min && sample-c.RTT.Min >= ackDelay {
			adjusted -= ackDelay
		}
	}
	c.RTT.Smoothed = weightedDuration(c.RTT.Smoothed, 7, adjusted, 1, 8)
	delta := c.RTT.Smoothed - adjusted
	if delta < 0 {
		delta = -delta
	}
	c.RTT.Variance = weightedDuration(c.RTT.Variance, 3, delta, 1, 4)
}
~~~

**复算测试末尾的 105 ms。** 首个样本让最小值与平滑值都为 100。握手确认前注入 150、报告 50，允许扣 50，平滑值保持 100。确认后将上限设成 10，同样输入只能扣到 140，更新为 `(7×100+140)/8=105`。这里直接调用平滑器，便于把“有没有样本”和“样本如何修正”分别验证。

## 复现同一上界不能重复采样的情形

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestRTTUsesLargestNewlyAcknowledgedPacket`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L53)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestRTTUsesLargestNewlyAcknowledgedPacket$' ./internal/recovery
~~~

**核对依据**　[RFC 9002 §5.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.1) · [RFC 9002 §5.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.2) · [RFC 9002 §5.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.3) · [RFC 9000 §18.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L443)

---

有了最近 RTT 和平滑 RTT，可以给乱序包留一段等待时间。哪一个值更适合定这个期限？[查看判丢条件](./loss)。
