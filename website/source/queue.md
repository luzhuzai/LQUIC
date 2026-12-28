# Write 如何预留偏移并排队发送

[开流](./opening)拿到的是一条流的编号。要在这条流上写入多少字节，还得同时看流与连接的发送额度。

应用想把 `EFGH` 放到流 0 的偏移 4，并在最后一个字节结束写入。假设这一轮只能再发两个新字节，能先把 FIN 放到 EF 上吗？不行。那等于向对端宣布最终大小是 6，以后再送到偏移 8 就会自相矛盾。

## 先算能承诺多少字节

假设待发队列有空间，单帧能放下四字节，流上限为 6，连接剩余额度充足。旧偏移是 4，允许增加 `min(4, 6−4) = 2`。下一次应从 6 开始接纳 GH。重传 EF 则仍使用偏移 4，不会让发送偏移再增加 2。把这个结论带进三个函数。

<EngineeringFigure kind="queue" />

**第一处，限制这次提交。**

在 sendStreamLocked 设置断点。进入普通 1-RTT 写入分支后，先检查连接状态、应用级写密钥与流。再用 streamPayload 限制本次长度，并检查 pending 队列容量。即使应用一次写了很多，内部也可只接纳其中一段。

## 先保留区间，再决定装进哪个帧

[internal/transport/connection.go · L2098–2117](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2098-L2117)

~~~go
if size := c.streamPayload(streamID); len(data) > size {
	data = data[:size]
}
if len(data) > 0 && len(c.pending) >= maxPending {
	if c.perf != nil {
		c.perf.QueueFull++
	}
	return 0, streams.ErrWouldBlock
}
off, n, err := st.WriteWithFIN(data, fin && len(data) == requestedLen)
if n < len(data) && (err == nil || errors.Is(err, streams.ErrWouldBlock)) {
	if c.perf != nil {
		c.perf.FlowBlocked++
	}
	c.notifyBlockedLocked(streamID)
}
if err != nil && n == 0 {
	return 0, err
}
sendFin := fin && n == requestedLen
~~~

这里有两种短写原因。装包空间不足时 `data` 已经被切短，调用 `WriteWithFIN` 前的条件先拦住 FIN。流控额度不足时，切片仍有四字节，只有进入流对象后才知道能接受几个。

**第二处，锁内预留偏移。**

[internal/streams/streams.go · L409–423](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L409-L423)

~~~go
	offset = s.sendOffset
	if len(p) > 0 {
		accepted, e := s.manager.sender.Reserve(s.id, offset, uint64(len(p)))
		if e != nil {
			return offset, 0, e
		}
		if accepted == 0 {
			return offset, 0, ErrWouldBlock
		}
		n = int(accepted)
		s.sendOffset += accepted
	}
	s.sendClosed = fin && n == len(p)
	return offset, n, nil
}
~~~

`offset` 在自增前保存，因此本例返回 `(4, 2, nil)`，`sendOffset` 变成 6，`sendClosed` 为假。若一个字节都分不到，则在修改偏移之前返回 `ErrWouldBlock`。外层用原始的 `requestedLen` 再核一次 FIN，避免把本轮子切片末尾误作整次写入末尾。

**第三处，决定是否扩展队尾。**

st.WriteWithFIN 返回偏移 off、接受长度 n 和错误。若额度不足，代码会通知阻塞，不能把未接受的部分视为已写入。最后一段全部接收时才允许附带结束标志。

[internal/transport/connection.go · L2138–2150](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2138-L2150)

~~~go
if n > 0 && len(c.pending) > 0 {
	tail := &c.pending[len(c.pending)-1]
	if prev, ok := tail.frame.(wire.StreamFrame); ok && tail.level == tlsquic.LevelApplication && prev.StreamID == streamID && !prev.Fin && prev.Offset+uint64(len(prev.Data)) == off && len(prev.Data)+n <= c.streamPayload(streamID) {
		prev.ExtendOwned(data[:n])
		prev.Fin = sendFin
		tail.frame = prev
		return n, err
	}
}
frame := wire.StreamFrame{StreamID: streamID, Offset: off, Fin: sendFin, Length: true}
frame.OwnData(data[:n])
c.queueAppLocked(frame)
return n, err
~~~

连续写入 abc 和 def 时，如果同一流的前一帧仍在队尾、未结束、偏移连续且合并后不超限，就能扩展到 abcdef。若中间插入了其他流的帧，这个队尾优化条件就不成立。新建帧时 OwnData 保留待发字节。

## 本地写入成功与对端确认相隔几步

写入返回只说明本地接受了相应字节。随后还需调度、装包、保护、交给 UDP、收到确认。FIN 也需要可靠交付。看下方测试时同时检查队列长度和拼接后的内容，再对照 composeLocked 的多帧装包。合并相邻流片段和一个包容纳多个帧是不同优化。

## 为什么测试要清空写入用的切片

下方用例走 `Stream.Write`。设单帧数据容量为 P，第一次写入三个头部字节，第二次写入 `2P−3` 字节。直接按 P 切第二次写入会产生三帧。这里先拿 `P−3` 填满第一帧，再放剩余 P 字节。留意针对较大写入的快速路径以及每轮锁内循环的次数限制。

[internal/transport/connection.go · L2339–2353](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2339-L2353)

~~~go
for i := 0; i < 16 && n < len(p); i++ {
	part := p[n:]
	// Use spare space in the last queued STREAM for the start of
	// a following Write. sendStreamLocked rechecks offset, FIN,
	// encryption level and flow credit before combining any bytes.
	if i == 0 && len(part) > 1024 && len(s.conn.pending) > 0 {
		last := s.conn.pending[len(s.conn.pending)-1]
		if prev, ok := last.frame.(wire.StreamFrame); ok && prev.StreamID == s.ID() && !prev.Fin && last.level == tlsquic.LevelApplication {
			if room := s.conn.streamPayload(s.ID()) - len(prev.Data); room > 0 && room < len(part) {
				part = part[:room]
			}
		}
	}
	k, e := s.conn.sendStreamLocked(s.ID(), part, false)
	n += k
~~~

[internal/transport/fill_test.go · L23–36](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/fill_test.go#L23-L36)

~~~go
header := []byte{10, 9, 8}
body := bytes.Repeat([]byte("b"), 2*c.streamPayload(3)-len(header))
want := append(bytes.Clone(header), body...)
for _, p := range [][]byte{header, body} {
	if n, e := s.Write(p); e != nil || n != len(p) {
		t.Fatal(n, e)
	}
	clear(p)
}
if e := s.Close(); e != nil {
	t.Fatal(e)
}
if len(c.pending) != 2 {
	t.Fatalf("expected two full frames, got %d", len(c.pending))
~~~

`clear(p)` 模拟调用者在 Write 返回后立刻复用内存。测试随后把待发帧拼回原文，还检查仅第二帧带有 FIN。如果队列只借用了调用者的切片，即使帧数和偏移全部正确，内容检查也会失败。

[丢包回放](./retransmit)为了观察单个包号，每次调用 `SendStream` 写两个字节后立即刷新。这样下一次写入时已经没有上一帧可以合并。六次写入对应六个原始包，是该实验主动制造的条件。

## 检查队尾合并、数据副本与 FIN {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestWriteFillsPreviousStreamFrame`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/fill_test.go#L11)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestWriteFillsPreviousStreamFrame$' ./internal/transport
~~~

假设队尾的 STREAM 帧已经确定，恰好还有一份 ACK 要回。把它们拼在一起会不会让 ACK 也被拥塞窗口挡住？跟着[装包与发送记录](./packing)走两次刷新。

**核对依据**　[internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2080) · [internal/transport/stream_frames.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_frames.go) · [internal/transport/compose.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/compose.go)
