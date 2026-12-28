# 从 Read 到 Write，流控如何解除阻塞？

[上一节](./flow)里，B 的连接额度只剩 5 字节。假设 B 正好写完这 5 字节。对端应用读走 5 字节，发送端的下一次写入就能立刻完成吗？

要让两端都知道这件事，至少要经过三步。接收端先记录消费位置，再按窗口策略决定是否提高额度，最后要把新的绝对上限送到发送端。任何一步没有完成，发送端都可能仍然缺少额度。

## 窗口为何在第 32 字节更新

换成快照里可以直接运行的例子。客户端发起单向流 2，服务端的连接和单流初始上限均为 64。只使用这一条流，暂不启用自动窗口调优。假设还没有收到 FIN。先交付偏移 63 的一个字节，再补齐前面 63 字节。

| 服务端进度 | 最高结束偏移 | 已消费 | 当前上限 | 等待发送的额度通知 |
| --- | ---: | ---: | ---: | --- |
| 仅末字节到达 | 64 | 0 | 64 | 无 |
| 填洞后读走 31 字节 | 64 | 31 | 64 | 无 |
| 再读一个字节 | 64 | 32 | 96 | 两条 |
| 新增的 32 字节到达 | 96 | 32 | 96 | 取决于发送进度 |

<CoreFigure kind="backpressure" />

为何不在首次收到偏移 63 时直接把窗口翻倍？一个很靠后的字节就能耗完接收额度，却完全不能证明应用有能力处理更多数据。如果每次读取一字节都发通知，又会产生大量很小的控制帧。因此这里用**应用已消费的位置**和半个初始窗口来决定更新时机。

[internal/transport/window.go · L39–45](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/window.go#L39-L45)

~~~go
func (c *Connection) receiveLimitLocked(stID uint64, connection bool, limit, consumed, initial uint64, reading bool) uint64 {
	if initial == 0 || consumed+initial/2 < limit && !c.cfg.AutoTuneReceiveWindow {
		return limit
	}
	if !c.cfg.AutoTuneReceiveWindow {
		return min(wire.MaxVarInt, consumed+initial)
	}
~~~

在 `receiveLimitLocked` 中代入 `limit=64`、`initial=64`。读到 31 时，`31+32<64` 仍成立，直接保留旧值。读到 32，条件变成 `64<64`，不再提前返回。新上限是 `32+64=96`。这个门槛是快照中关闭自动调优时的策略，QUIC 没有规定所有接收端都要等到半个窗口才更新。

## 连接有额度，为什么流仍可能写不动

`updateCreditLocked` 先看整条连接的累计消费，再看具体流的读取位置。两者分别决定是否排队 MAX_DATA 和 MAX_STREAM_DATA。若流已知最终大小等，更新流额度的条件也会不同。

[internal/transport/connection.go · L2300–2315](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2300-L2315)

~~~go
limit, _, _ := c.streamManager.ReceiveUsage()
if next := c.receiveLimitLocked(0, true, limit, c.streamManager.Consumed(), c.cfg.TransportParameters.InitialMaxData, reading); next > limit {
	c.streamManager.ExtendReceiveLimits(next, 0)
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxDataFrame{Maximum: next}})
}
select {
case <-st.ReadDone():
default:
	if _, final := st.ReceiveFinalSize(); !final {
		id := st.ID()
		limit = c.streamManager.ReceiveStreamLimit(id)
		if next := c.receiveLimitLocked(id, false, limit, st.ReceiveOffset(), c.localStreamReceiveLimit(id), reading); next > limit {
			c.streamManager.ExtendReceiveStreamLimit(id, next)
			c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.MaxStreamDataFrame{StreamID: id, Maximum: next}})
		}
	}
~~~

假设两条通知都已排队，但只把 MAX_DATA 先送到客户端。此时连接还有 32 字节，流 2 却仍然卡在 64，它可以新增的量是 `min(32,0)=0`。等第二条通知把流 2 上限也提到 96，客户端才可以继续发送 32 字节。另一条流若同时消耗了部分连接额度，这个结果还要再缩小。

## Go 写调用在哪里等待

`SendStream` 可以只接纳一段数据。更上层的 `Stream.Write` 则会记下本次进度，遇到暂时阻塞时等待活动通知，再尝试尚未写入的部分。流控和本地队列已满都可能产生 `ErrWouldBlock`，所以看到一个阻塞的 goroutine 还不能确定瓶颈在哪。

[internal/transport/connection.go · L2359–2374](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2359-L2374)

~~~go
var wait chan struct{}
if n == 0 && errors.Is(err, streams.ErrWouldBlock) {
	if s.conn.activity == nil {
		s.conn.activity = make(chan struct{})
	}
	wait = s.conn.activity
}
s.conn.mu.Unlock()
total += n
p = p[n:]
if err != nil && !errors.Is(err, streams.ErrWouldBlock) {
	return total, err
}
if n != 0 {
	continue
}
~~~

`p=p[n:]` 只丢弃已经接纳的前缀。若这轮完全没有进展且返回 `ErrWouldBlock`，写入方会在锁内取得 `activity`，释放连接锁后再等待。这样负责处理新额度的收包路径还能取得锁。活动通知表示值得重试，不能保证额度一定足够。后续的等待还会检查取消和连接关闭。

## 在临界位置核对两个断言

在[课程快照](../basics/why#第一次运行-lquic)根目录运行下面的测试。

~~~sh
go test -count=1 -v -run '^TestReceiveCreditBasedOnConsumption$' ./internal/transport
~~~

[internal/transport/reliable_reset_test.go · L197–213](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/reliable_reset_test.go#L197-L213)

~~~go
for i := 1; i <= 32; i++ {
	if n, err := s.Read(make([]byte, 1)); n != 1 || err != nil {
		t.Fatal(n, err)
	}
	if i < 32 && len(c.pending) > 0 {
		t.Fatalf("released credit too early after %d byte(s)", i)
	}
}
if len(c.pending) != 2 || c.pending[0].frame != (wire.MaxDataFrame{Maximum: 96}) || c.pending[1].frame != (wire.MaxStreamDataFrame{StreamID: 2, Maximum: 96}) {
	t.Fatal(c.pending)
}
if err := deliver(64, 32); err != nil {
	t.Fatal(err)
}
if err := deliver(96, 1); err == nil || errorCode(err) != 3 {
	t.Fatal(err)
}
~~~

注意测试逐次检查前 31 次读取均不产生通知，再检查两帧都通告 **96**。随后允许偏移 64 开始的 32 字节，却拒绝从 96 开始再写一字节，因为其结束位置已经达到 97。这个测试直接给服务端输入帧，断言本地排队与接收边界。动画最后一步中通知到达客户端的过程是协议推演，测试没有真的把它们发上网络。

**核对依据**　[RFC 9000 §4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1) · [RFC 9000 §4.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.2) · [内部等待分支](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2379-L2392)

---

拿到更多流控额度，只意味着对端愿意接收。路径上还能同时放多少在途字节，要由另一套机制决定。[拆解 NewReno 的窗口变化](./congestion)。
