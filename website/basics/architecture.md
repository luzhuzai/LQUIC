# QUIC 的分层与装包，从 Write 到 UDP 数据报

在[上一次回显](./echo)中，一行 `stream.Write(payload)` 会产生几个 UDP 数据报？只看这行代码无法确定。应用提供一段连续字节，传输层按照发送预算、路径能承载的大小和待发送的控制信息来装包。

## 拆开一个 UDP 数据报

下图假设握手已经完成，发送端同时有两条流的内容和一份确认要发。为便于观察，图中画出了接收端解除包保护后的逻辑结构。

<BasicFigure kind="layers" />

- **连接**维护密钥、包号、恢复计时器和流等状态。连接 ID（CID）帮助端点将收到的数据报交给相应连接，连接可以在生命周期中使用不同的 CID。
- **流**是应用读写的有序字节序列。流 0 和流 4 都是客户端发起的双向流，两个流的偏移各自从 0 开始。
- **帧**表达具体操作。例如 ACK 确认已接收的包，STREAM 携带某段流数据，MAX_DATA 提高连接级流量控制上限。
- **包**是包保护和确认跟踪的重要单位。图里的两个 STREAM 帧共享包号 42。如果整个包丢了，两段数据都可能需要恢复。

一个 UDP 数据报还可以合并多个 QUIC 包，例如握手时的 Initial 和 Handshake 包。短头包不含显式包长，若与其他包合并，只能排在末尾。QUIC DATAGRAM 则是一种可协商的扩展帧，和外层 UDP 数据报处于不同层次。

## 把一次写入追到网络

从 [examples/extensions/main.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L123) 的 `runClient` 读起。它拿到连接，先调用 `SendDatagram` 发送遥测消息，再打开流并写入字符串。

| 步骤 | 要回答的问题 | 源码入口 |
| --- | --- | --- |
| 选择数据 | 在候选帧中如何选择要服务的流？ | [流优先级](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/priority.go) |
| 组帧装包 | 这次还能放进哪些内容？ | [compose.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/compose.go) |
| 编码 | 包头和帧如何变成字节？ | [header.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go) · [frames.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go) |
| 保护 | 怎样保护载荷和部分头部字段？ | [包保护](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection.go) |
| 记录发送 | ACK 到来时如何找到发送记录？ | [recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L205) |

这些入口是阅读地图，具体调用路径会随包类型和发送状态变化。读取方向则需要解析必要的头部字段、解除保护并验证包，再按帧更新状态。收到 STREAM 帧后，流重组器检查偏移，应用读取连续的部分。

## 在哪里失去了 Write 的边界？

设一条流当前每帧能放 `P` 字节应用数据，先写 3 字节消息头，再写 `2P − 3` 字节正文。若前 3 字节还在队尾，可以用接下来的 `P − 3` 字节填满第一帧，剩下 `P` 字节刚好占第二帧。为什么不能总是这样做？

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

把最长的条件拆成三个检查。先确认队尾属于应用数据级别的同一条流，然后确认前一段未结束且末尾正好等于新偏移，最后确认加上这次接纳的 `n` 字节仍放得下。任何一步不满足，代码就准备另一帧。这里的 `n` 可以小于整个正文。若消息头早已发出，当然也没有机会再修改那个已发包。

```sh
go test -count=1 -v -run '^TestWriteFillsPreviousStreamFrame$' ./internal/transport
```

[internal/transport/fill_test.go · L23–37](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/fill_test.go#L23-L37)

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
}
~~~

代码用 `streamPayload(3)` 取出前面定义的 `P`，这里的 3 是流 ID。仅靠 `len(c.pending)` 还看不出头部和正文是否正确衔接。再沿队列累加已看到的字节数，下一帧的起点必须正好等于这个数。

[internal/transport/fill_test.go · L38–48](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/fill_test.go#L38-L48)

~~~go
var got []byte
for i, q := range c.pending {
	f := q.frame.(wire.StreamFrame)
	if f.Offset != uint64(len(got)) || len(f.Data) != c.streamPayload(3) || f.Fin != (i == 1) {
		t.Fatal(i, f.Offset, len(f.Data), f.Fin)
	}
	got = append(got, f.Data...)
}
if !bytes.Equal(got, want) {
	t.Fatal("pending stream data changed")
}
~~~

测试写完立刻清空调用方的切片。它检查队列有两帧、偏移首尾相接、只有第二帧携带 FIN，最后再把数据拼回去比对。这样即使帧数刚好正确，也不会放过队列错误引用了调用方内存的情况。

## 两帧一定占两个包吗？

再看开头包 42 的组装。假设包长上限 1,200，目标 CID 长 8，包号占 2 字节。流 0 第一帧有类型 1 字节、流 ID 1 字节、偏移 200 占 2 字节、长度 100 占 2 字节，连同正文共 106 字节。

[internal/transport/compose.go · L35–54](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/compose.go#L35-L54)

~~~go
func (c *Connection) composeLocked(index, ordered int, frames []wire.Frame) ([]wire.Frame, int, bool) {
	q := c.pending[index]
	frames = append(frames, q.frame)
	n := packedLength(q.frame)
	if n < 0 || c.mp != nil || c.paths.candidate != nil || c.state != StateEstablished || q.level != tlsquic.LevelApplication || !c.handshakeConfirmed {
		return frames, 1, false
	}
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

`left` 先减去首字节、目标 CID、包号、16 字节认证标签和已选帧，得到 `1200 − 1 − 8 − 2 − 16 − 106 = 1067`。若有待发确认，5 字节只是一道初筛。确认范围多时 ACK 会长得多，所以还要编码后再判断。装得下才放到首位，并扣掉实际长度，后续才有机会再放流 4 的帧。

这里还有一个容易遗漏的提前返回。即使剩余容量很大，握手尚未确认、正在验证候选路径等情况也会退出这条合包路径。理解测试断言时，要区分“写出了两帧”和“网络发出了两个 UDP 数据报”。

## 三种不同的发送限制

假设应用想发送 2,000 字节新数据，本条流还允许发送 900 字节，连接级额度剩 600 字节。两项流量控制合在一起允许发送 **600 字节新数据**。它们限制的是对端需要承接的数据量。

若拥塞窗口只剩 400 字节可用，且这些数据都计入在途字节，本次还要扣除包头、帧头和认证开销，能够放入的业务字节就小于 400。若路径能承载的单包更小，还得拆包。重发同一个流区间不消耗新的流量控制额度，却仍要考虑网络拥塞。

## 动手找出两个方向的编号

再次运行第一章的 `TestVerifiedLocalEcho`，阅读 [服务端的 serve](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L90)。定位 `AcceptStream`、`io.Copy(stream, stream)` 和 `stream.Close()`。

同一个双向流对象能同时用于读取请求和写回响应。两个方向的流 ID 相同，但偏移独立。两个端点发送的包号也各自维护，ACK 中的包号要放回对应方向和包号空间解读。

::: details 自测 · 一次写入 2,000 字节，接收端会恰好读两次，每次 1,000 字节吗？
不能保证。流保留字节的顺序，不保留 Write 调用的边界。接收端每次能读多少，还取决于缓冲区大小和已连续到达的数据量。消息边界需要应用自行编码，例如增加长度前缀。
:::

**讨论题**　图中的包 42 丢失后，两个 STREAM 帧和一个 ACK 帧是否都需要原样发一遍？回看[补发与去重](./reliability)的恢复规则。

[帧的定义](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4) · [合并多个包](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2) · [流量控制](https://www.rfc-editor.org/rfc/rfc9000.html#section-4)

如果把这两条流的内容换成 HTTP 请求，谁来分配流，谁负责保护数据？下一节把[HTTP/2 和 HTTP/3 的协议层次](./stack)并排画出来。
