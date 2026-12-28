# ACK 区间如何生成和清理发送记录

[装包](./packing)让发送端留下了按包号查找的记录。现在从另一端开始跟踪，看看哪一份回执能释放这些记录。

把 [六包实验](./retransmit)停在 80 ms。接收端看到了 1、2、4、5。如果只回“最大包号 5”，发送端分不清 3 到底到了没有。如果只说“已连续收到 2”，它又无法释放 4、5 的发送记录。ACK 需要把离散集合压缩成若干段。这里用闭区间，让单独一个包也能写成 `[n,n]`。

ACK 有两个方向。接收端记录对端的包号，发送端消费对端发来的 ACK。调试时先写下连接角色和包号空间，否则很容易拿自己的 next 去解释接收区间。

<EngineeringFigure kind="ack" />

## 接收侧维护降序闭区间

pnSpace.record 检查 floor、查重并合并相邻区间。依次收到 4、1、0、3、2、5 时，2 把 [3,4] 与 [0,1] 接起来，最终只剩 [0,5]。快照最多保留 64 个区间。淘汰旧区间后同步推进 floor，避免非常旧的重复包被再次交付。

[internal/transport/ack.go · L64–71](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go#L64-L71)

~~~go
func (s *pnSpace) scheduleAck(now time.Time, immediate bool, delay time.Duration) {
	if immediate || s.ackPending || delay <= 0 {
		s.ackDue = time.Time{}
	} else {
		s.ackDue = now.Add(min(delay, 10*time.Millisecond))
	}
	s.ackPending = true
}
~~~

先手算 3 晚到的情况。数组为 `[4,5] [1,2]`，从大到小找，跳过第一个区间后 `i=1`。此时 3 大于第二区间上界 2，所以不是重复包。它又恰好连到两侧。

[internal/transport/ack.go · L27–52](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go#L27-L52)

~~~go
func (s *pnSpace) record(pn uint64, now time.Time) bool {
	if pn < s.floor {
		return false
	}
	i := 0
	for i < len(s.ranges) && pn < s.ranges[i].Smallest {
		i++
	}
	if i < len(s.ranges) && pn <= s.ranges[i].Largest {
		return false
	}
	if i > 0 && pn+1 == s.ranges[i-1].Smallest {
		s.ranges[i-1].Smallest = pn
		if i < len(s.ranges) && pn == s.ranges[i].Largest+1 {
			s.ranges[i-1].Smallest = s.ranges[i].Smallest
			s.ranges = slices.Delete(s.ranges, i, i+1)
		}
	} else if i < len(s.ranges) && pn == s.ranges[i].Largest+1 {
		s.ranges[i].Largest = pn
	} else {
		s.ranges = slices.Insert(s.ranges, i, wire.AckRange{Smallest: pn, Largest: pn})
		if len(s.ranges) > maxAckRanges {
			s.floor = s.ranges[maxAckRanges].Largest + 1
			s.ranges = s.ranges[:maxAckRanges]
		}
	}
~~~

第一步把高区间的左端降到 3。第二步再降到 1，删除低区间。最终数组只剩 `[1,5]`。若再送一次 3，搜索直接落入已覆盖区间，在修改状态前返回 false。可以在测试副本中把循环输入换成 `[]uint64{1,2,4,5,3,0}`。测试已经为每个包号调用两次 record。处理 3 后停下检查合并结果，最后再收到 0，让原有的 `[0,5]` 断言继续成立。

## 有了区间，什么时候发出去

scheduleAck 在需要立即确认、已经挂起一次确认或没有可用延迟时清零到期时间。否则这里把等待限制在 10 ms 以内。64 和 10 ms 都是此版本的工程选择。

到期后构造的帧直接取第一段的右端作上界。应用数据空间的延迟从**最大包号到达**算起。上例里补进 3 不会把最大包号 5 的到达时刻改写为 3 的到达时刻。

[internal/transport/ack.go · L76–85](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go#L76-L85)

~~~go
func (c *Connection) buildAckLocked(space int, s *pnSpace) wire.AckFrame {
	f := wire.AckFrame{LargestAcked: s.ranges[0].Largest, Ranges: s.ranges}
	if space == int(recovery.Application) {
		f.Delay = uint64(max(0, time.Since(s.largestAt).Microseconds())) >> c.cfg.TransportParameters.AckDelayExponent
	}
	if e := s.ecn; e != (wire.ECNCounts{}) {
		f.ECN = &e
	}
	return f
}
~~~

## 发送侧按确认结果清账

handleAckLocked 拒绝早期级别中的 ACK 和超出已发范围的确认。使用对端的 AckDelayExponent 还原延迟，再由 AppendAcknowledged 返回已确认与判丢记录。

[internal/transport/connection.go · L2592–2611](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2592-L2611)

~~~go
for _, ap := range acked {
	for _, v := range ap.Frames {
		c.ackStreamFrameLocked(v)
		if sf, ok := v.(wire.StreamFrame); ok {
			sf.ReleaseData()
		}
		if retire, ok := v.(wire.PathRetireConnectionIDFrame); ok && c.mp != nil {
			if route := c.mp.routes[retire.PathID]; route != nil {
				route.ids.ackRetirement(retire.Sequence)
			}
		}
		if retire, ok := v.(wire.RetireConnectionIDFrame); ok {
			c.cids.ackRetirement(retire.Sequence)
		}
		if _, ok := v.(wire.HandshakeDoneFrame); ok {
			c.handshakeConfirmed = true
			c.recovery.SetHandshakeConfirmed()
		}
	}
}
~~~

## 缺口在发送端怎样保留下来

回到 3 还没到的时刻。发送记录按包号升序，ACK 区间按上界降序。要让两个游标同方向移动，代码从区间数组的尾部开始。`ri=1` 指向 `[1,2]`，处理到 PN 3 时切换到 `[4,5]`，但其下界 4 仍大于 3，于是把 PN 3 放入 `holes`。

[internal/recovery/recovery.go · L370–389](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L370-L389)

~~~go
end, ri := 0, len(valid)-1
var holes []SentPacket
for end < len(d.sent) && d.sent[end].Number <= largest {
	p := d.sent[end]
	end++
	for ri >= 0 && valid[ri].Largest < p.Number {
		ri--
	}
	if ri < 0 || valid[ri].Smallest > p.Number {
		holes = append(holes, p)
		continue
	}
	if acked == nil {
		acked = make([]SentPacket, 0, min(4, len(d.sent)))
	}
	acked = append(acked, p)
	c.Congestion.BytesInFlight -= p.Bytes
	noteAck(p)
}
d.consume(end, holes)
~~~

PN 4、5 命中后各扣一次在途字节。PN 6 在循环条件外，连比较区间的机会都没有。清理前缀后，关注的记录变成 3 和 6。此处保留缺口，接下来还要独立进行[判丢计算](./retransmit)。如果重复同一份 ACK，已移出的记录不会让在途字节再次减少。

已确认的 STREAM 帧会推进流完成状态并释放持有的数据。这个步骤证明传输层确认，不能替代“服务端已经写入数据库”的业务回复。下方测试特别检查区间淘汰后的重复检测。

## 核对区间合并与旧包淘汰 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestBoundedAckIntervals`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack_test.go#L10)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestBoundedAckIntervals$' ./internal/transport
~~~

这次遍历留下了 PN 3 和 PN 6。为什么下一份 ACK 只需确认 6，就可能触发 3 的重发？在[三条恢复轨迹](./retransmit)里看同一份发送历史如何分叉。

**核对依据**　[internal/transport/ack.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2537) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L307) · [RFC 9000 §19.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3)
