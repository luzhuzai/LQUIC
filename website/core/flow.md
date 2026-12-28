# 流量控制与最终大小

流量控制保护接收端。发送端同时受单流上限和连接上限约束。MAX_STREAM_DATA 与 MAX_DATA 给出单调增长的绝对上限，收到一个旧值不能把已获额度缩小，也不能把每次通知当成新增额度累加。

## 做一张接收账表

假设流 A、B 各限 100，连接限 150。区间均为左闭右开。开始时两条流都没收到字节。

| 事件 | A 的最高结束偏移 | B 的最高结束偏移 | 合计 |
| --- | --- | --- | --- |
| A 收到 [60,80) | 80 | 0 | 80 |
| A 补齐 [0,60) | 80 | 0 | 80 |
| B 收到 [0,50) | 80 | 50 | 130 |
| A 重复 [60,80) | 80 | 50 | 130 |

此时 B 最多还能向前推进 20。若 A 收到 RESET_STREAM，最终大小为 95，A 的记账值上升 15，B 只剩 5。重置不能让在途数据绕过连接级限额。若声明的最终大小只有 70，则与已收到的 80 冲突。

<CoreFigure kind="flow" />

## 应用读取怎样影响发送端

读取会释放本地缓冲。对端必须实际获得更高的上限，才知道可以继续推进。接收者可按消费量和窗口策略提前更新，避免在每个字节后发送通知。重传原有区间不再消耗新流额度，但占用网络预算。

在[流控实验](../experiments/flow)分别改变连接和单流上限，找出每一次阻塞的责任层。

## 为什么要把缺口也算进去

如果只按实际收到的字节扣额度，发送端可以先在许多条流的高偏移处各发一个字节。接收端必须为后续填洞留出能力，却几乎没有消耗连接额度。按每条流的最高结束偏移计费，就把缺口和已经到达的字节一起纳入上限。这个数也不同于此刻占用的缓冲内存。

在 `internal/flowcontrol/flowcontrol.go` 里，`Receiver.update` 的 `end` 是本次结束位置，`state.highest` 是这条流已计费的最大位置，`r.used` 汇总全连接的累计用量。

[internal/flowcontrol/flowcontrol.go · L67–83](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol.go#L67-L83)

~~~go
state := r.streams[streamID]
if state.final && (end > state.highest || final && end != state.highest) || final && end < state.highest {
	return ErrFinalSize
}
if end > r.streamLimitLocked(streamID) {
	return ErrFlowControl
}
newHighest := max(end, state.highest)
delta := newHighest - state.highest
if delta > r.maxData-r.used {
	return ErrFlowControl
}
if !commit || delta == 0 && (!final || state.final) {
	return nil
}
r.used += delta
state.highest = newHighest
~~~

把表中 A 补洞的一行代进去。`end=60`，旧值 80，取较大者仍是 80，`delta=0`。声明最终大小 95 时，`delta=15`，连接剩余 20，允许提交。若改为另一个独立情景，B 先推进到 60，连接仅剩 10。此时 A 的 95 仍在单流上限内，却会因 `15 > 10` 得到 `ErrFlowControl`。若声明 70，在检查额度之前就已经触发 `ErrFinalSize`。

## 发送端如何只写入允许的前缀

换到发送端，假设本端记录的 A 已用 95、B 已用 50，且双方额度均未更新。应用希望给 B 再写 30 字节。`Sender.Reserve` 只为连续新增数据预留位置，先核对起始偏移，再取三个约束中的最小值。

[internal/flowcontrol/flowcontrol.go · L251–263](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol.go#L251-L263)

~~~go
func (s *Sender) Reserve(id, offset, length uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[id] != offset {
		return 0, ErrOffset
	}
	n := min(length, s.streamLimitLocked(id)-offset, s.maxData-s.used)
	if n > 0 {
		s.used += n
		s.streams[id] = offset + n
	}
	return n, nil
}
~~~

本次 `min(30,100−50,150−145)=5`，B 推进到 55。重复同样的 `MAX_DATA=150` 不会解除阻塞。即使提高连接额度到 200，此后 B 也最多再写 45，除非另有流级更新。

## 回收流对象会归还连接额度吗

下面测试把数值缩小到连接 12、单流 10。流 0 先收 `[3,7)` 再收 `[0,4)`，最高值为 7。预检 9 不应改账，正式提交最终大小 9 两次只增长 2。另一条流再声明 4 会令连接总量为 13，因此失败。

[internal/flowcontrol/flowcontrol_test.go · L34–44](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol_test.go#L34-L44)

~~~go
r.Consume(0, 4)
r.Consume(0, 3)
r.Consume(0, 100)
if r.Consumed() != 4 {
	t.Fatal(r.Consumed())
}
r.Consume(0, 9)
r.ForgetStream(0)
if _, _, used := r.Limits(); used != 9 || r.Consumed() != 9 {
	t.Fatal(used, r.Consumed())
}
~~~

`Consume` 接受累计消费位置。第一次消费到 4，随后回退到 3 或越过已收位置到 100 都无效。最终消费到 9 并执行 `ForgetStream`，两个连接计数仍各为 9。删除单流状态后若把总量减回零，发送端与接收端就会对同一个绝对上限产生不同理解。

## 验证最终大小与累计用量

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestReceiveFinalSizeHighWaterAndReclamation`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol_test.go#L8)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestReceiveFinalSizeHighWaterAndReclamation$' ./internal/flowcontrol
~~~

**核对依据**　[RFC 9000 §4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1) · [RFC 9000 §4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5) · [RFC 9000 §19.9](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.9) · [RFC 9000 §19.10](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.10) · [internal/flowcontrol/flowcontrol.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol.go)

---

现在 B 只能前进 5 字节。如果对端应用刚读走 5 字节，写调用就能马上继续吗？[跟踪读取到写入恢复的反馈](./backpressure)。
