# RTT 实验，ACK 延迟可以扣多少？

在[上一个实验](./ack)里，ACK 只告诉我们收到了哪些包，我们把延迟字段固定为零。现在换到发送端。发送时间是 0 ms，收到确认时是 106 ms。对端说它在收到最大包号后等了 10 ms 才发出 ACK。能直接把网络往返时间写成 96 ms 吗？

## 先固定第一次测量

设第一次有效 RTT 样本为 80 ms，平滑 RTT 初值也是 80 ms，平滑绝对偏差初值为 40 ms。第二个样本来自握手确认后的应用数据包，对端的最大 ACK 延迟是 25 ms。以下每次调整都从同一个初始状态重新计算。

<ObservationLab mode="rtt" />

## 用两次反例检查修正条件

按“还原示例”。当前最小值为 80，第二次实测 106，扣去 10 后还有 96。新样本可以参与平滑。新平滑值为 `(7 × 80 + 96) / 8 = 82 ms`，再用 `(3 × 40 + |82 − 96|) / 4` 得到偏差 33.5 ms。

- **触碰下限**。原始值改成 84，若扣掉 10，只剩 74，低于目前观察过的最小值。因此这次保留 84，平滑结果为 80.5。
- **触碰上限**。对端填 45，本地最多采纳 25。原始值 120 扣掉 25 后得到 95，平滑结果为 81.875。

试着把第二次样本进一步调到 70。此时最小值也降为 70，任何正延迟都不能从这次测量中扣除。橙线始终留在首个样本 80，方便与新最小值比较。

## 把图中的四条横线对应到变量

阅读 `updateRTT` 的后半段。`sample` 是原始值，`c.RTT.Min` 参与下限检查，`adjusted` 是参与加权的修正值。代码先限制 `ackDelay`，再用差值比较，避免时间加法溢出。

[internal/recovery/recovery.go · L452–468](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L452-L468)

~~~go
if sample < c.RTT.Min {
	c.RTT.Min = sample
}
adjusted := sample
if application {
	if ackDelay < 0 {
		ackDelay = 0
	}
	if c.handshakeConfirmed && ackDelay > c.maxAckDelay {
		ackDelay = c.maxAckDelay
	}
	// Equivalent to sample >= min_rtt + ack_delay without risking
	// overflow in the addition.
	if sample >= c.RTT.Min && sample-c.RTT.Min >= ackDelay {
		adjusted -= ackDelay
	}
}
~~~

平滑值变化得慢，因为旧值占七份，新值只占一份。这个版本计算偏差时用更新后的平滑值。第一次采样及最大确认包号是否有资格提供样本，见[采样原理](../core/rtt)。

[internal/recovery/recovery.go · L469–475](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L469-L475)

~~~go
	c.RTT.Smoothed = weightedDuration(c.RTT.Smoothed, 7, adjusted, 1, 8)
	delta := c.RTT.Smoothed - adjusted
	if delta < 0 {
		delta = -delta
	}
	c.RTT.Variance = weightedDuration(c.RTT.Variance, 3, delta, 1, 4)
}
~~~

## 单独看一次握手确认的影响

在[固定快照](../basics/why#第一次运行-lquic)根目录执行。下面的用例用另一组数字检验握手确认前后延迟上限是否生效。

~~~sh
go test -count=1 -v -run '^TestRTTUsesLargestNewlyAcknowledgedPacket$' ./internal/recovery
~~~

[internal/recovery/recovery_test.go · L68–77](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L68-L77)

~~~go
c.updateRTT(150*time.Millisecond, 50*time.Millisecond, true)
if c.RTT.Smoothed != 100*time.Millisecond {
	t.Fatalf("pre-confirmation adjustment = %v", c.RTT.Smoothed)
}
c.SetHandshakeConfirmed()
c.SetMaxAckDelay(10 * time.Millisecond)
c.updateRTT(150*time.Millisecond, 50*time.Millisecond, true)
if c.RTT.Smoothed != 105*time.Millisecond {
	t.Fatal(c.RTT)
}
~~~

先前平滑值为 100。确认后上限设为 10，报告值仍为 50。第二次输入 150 只扣 10，因此得到 `(700 + 140) / 8 = 105`。这和点击“触碰上限”走的分支一致。

[RTT 估算规则 · RFC 9002 §5.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-5.3)

下一节把滑块还原到两个样本都为 80、延迟为 0 的情形。[包龄从 89 ms 变成 90 ms 时会发生什么](./loss)？
