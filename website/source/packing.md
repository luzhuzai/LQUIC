# 从待发帧到受保护的包和发送记录

[发送队列](./queue)里已有一帧 `data`，偏移为 0，末尾附带 FIN。与此同时还欠对端一份 ACK。若拥塞窗口暂时没有空间，两帧都得等吗？对端会不会因为收不到 ACK 而以为先前的数据丢了？

## 先看什么能够一起装包

假设单路径连接已确认握手，包长上限 1200，目标 CID 长 8 字节，包号长度为 1。首字节、CID、包号与认证标签共占 `1 + 8 + 1 + 16 = 26` 字节。下面按当前实现的带长度 STREAM 帧来算。

[internal/transport/compose.go · L14–24](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/compose.go#L14-L24)

~~~go
func packedLength(frame wire.Frame) int {
	switch f := frame.(type) {
	case wire.StreamFrame:
		if !f.Length {
			return -1
		}
		n := 1 + wire.VarIntLen(f.StreamID) + wire.VarIntLen(uint64(len(f.Data))) + len(f.Data)
		if f.Offset != 0 {
			n += wire.VarIntLen(f.Offset)
		}
		return n
~~~

流 ID 为 0、偏移 0、正文长 4，这帧占 `1 + 1 + 1 + 4 = 7` 字节。偏移为 0 时不另编码，FIN 占帧类型的一位。若没有长度字段，接收端会一直读到包尾，后面就不能再串接另一帧。这解释了这里的 `-1`，它让当前实现停止尝试合并。

[internal/transport/compose.go · L42–54](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/compose.go#L42-L54)

~~~go
ps := &c.spaces[2]
left := c.packetLimit() - 1 - len(c.cfg.PeerConnID) - packetNumberLen(ps.next, c.largestAcked[2]) - 16 - n
ack := false
if ps.ackPending && left >= 5 {
	a := c.ackFrameLocked(2)
	var b [64]byte
	if encoded, err := a.AppendTo(b[:0]); err == nil && len(encoded) <= left {
		frames[0] = a
		frames = append(frames, q.frame)
		left -= len(encoded)
		ack = true
	}
}
~~~

还剩 `1200 − 26 − 7 = 1167` 字节。若要确认的最大包号是 0，延迟编码为 0，只有一个区间且没有 ECN 计数，最短 ACK 帧用 5 字节就能装下。实际代码还会试编码，因为确认范围或字段值都可能增大。到这里只能说明**包装得下**。

## 装得下，为什么还要分开发

<EngineeringFigure kind="packing" />

[internal/transport/connection.go · L1671–1691](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1671-L1691)

~~~go
ackEliciting := false
hasPadding := len(plain) > plainLen
retrans := make([]any, 0, len(frames))
for _, f := range frames {
	if f.FrameType() == 0 {
		hasPadding = true
	}
	if ackElicits(f) {
		ackEliciting = true
		switch f.(type) {
		case wire.DatagramFrame, wire.PingFrame, wire.PathResponseFrame, wire.PathChallengeFrame:
		default:
			retrans = append(retrans, f)
		}
	}
}
inFlight := ackEliciting || hasPadding

if !probe && inFlight && !cc.CanSend(size) {
	return errCongestionBlocked
}
~~~

STREAM 会引发确认，加入它就要检查拥塞窗口。此处的纯 ACK 包没有附加 PADDING，不引发确认，也不计入在途字节。假如另加了填充，`hasPadding` 就会改变判断。还要单独遵守路径大小和抗放大限制。

[internal/transport/compose.go · L161–169](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/compose.go#L161-L169)

~~~go
	if c.state != StateClosed && (errors.Is(err, errAmplificationBlocked) || errors.Is(err, errCongestionBlocked) || errors.Is(err, errPacingBlocked)) {
		return nil
	}
	return err
}
index = commit
if ack {
	c.spaces[2].ackPending = false
}
~~~

合包时若碰到发送限制，函数先返回，尚未清掉这份 ACK。外层 [flushLocked 的后续循环](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1484-L1508) 再检查到期的确认。只要当前路径允许，就能把纯 ACK 单独交给输出队列，STREAM 继续留在 `pending`。

## 同一包在三个位置留下什么

放开窗口，再安排一次待发确认。此时两帧可以一起发出。把装包结果与发送记录逐项对照。

[internal/transport/connection.go · L1715–1725](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1715-L1725)

~~~go
for i := pnLen - 1; i >= 0; i-- {
	packet = append(packet, byte(pn>>uint(8*i)))
}
packet, err = c.keysWrite[level].SealOnPathInto(packet, pathID, pn, packet, plain)
if err != nil {
	return err
}

if err = c.keysWrite[level].ProtectHeader(packet, pnOff, h.Form == wire.LongHeader); err != nil {
	return err
}
~~~

先编码包号，拿完整头部作为附加认证数据，保护载荷后再保护头部。输出包含两帧的编码结果。下一步把这次发送记入恢复器。

[internal/transport/connection.go · L1739–1742](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1739-L1742)

~~~go
if err := cc.OnPacketSent(recovery.Space(space), recovery.SentPacket{MTUProbe: c.mtu.sending, ECN: mark, Number: pn, SentAt: time.Now(), Bytes: len(packet), AckEliciting: ackEliciting, InFlight: inFlight, Retransmittable: len(retrans) > 0, Frames: retrans}); err != nil {
	return err
}
ps.next++
~~~

`Bytes` 记录整包长度。`Frames` 则使用上面筛选过的 `retrans`，本例只有 STREAM。确认信息随时可能变化，恢复时应参考最新接收状态。随后才将 [受保护数据报放入输出队列](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1765-L1775)。所以在 `OnPacketSent` 断点看到记录，还不能断言操作系统已经把包发到网络。

## 让两个分支都执行一次

[internal/transport/scheduler_test.go · L118–132](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/scheduler_test.go#L118-L132)

~~~go
c.spaces[2].record(0, time.Now())
c.spaces[2].scheduleAck(time.Now(), true, 0)
c.recovery.Congestion.Window = 0
if err = c.flushLocked(); err != nil || len(c.out) != 1 || len(c.pending) != 1 || c.spaces[2].ackPending {
	t.Fatalf("blocked ACK fallback %v", err)
}
c.recovery.Congestion.Window = 12000
c.spaces[2].scheduleAck(time.Now(), true, 0)
if err = c.flushLocked(); err != nil || len(c.out) != 2 || len(c.pending) != 0 || c.spaces[2].ackPending {
	t.Fatal("combined packet", err)
}
p, ok := c.recovery.ProbePacket(recovery.Application)
if !ok || len(p.Frames) != 1 || !p.Frames[0].(wire.StreamFrame).Fin {
	t.Fatal(p)
}
~~~

测试特意把窗口设置成 0，再改回 12000。前一轮输出数为 1、队列剩 1。后一轮输出数累计为 2、队列归零。最后检查恢复器可用于探测的记录中只有一帧，且 FIN 仍在。这里的零窗口是测试直接设置的条件，前面手算的头部大小也没有作为用例断言。

~~~sh
go test -count=1 -v -run '^TestCoalescedFINAndAck$' ./internal/transport
~~~

现在把角色对调。刚才本端替对方确认接收，现在要等对方确认自己的包。若它收到了 1、2、4、5，发送记录如何逐条清理？到[ACK 区间处理](./ack)继续追踪。
