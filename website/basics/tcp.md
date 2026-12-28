# TCP 队头阻塞，为什么图片丢包会拖慢样式表？

上一节只有一个[流的读取位置](./bytes)。现在让图片 A 和样式表 B 共用连接，图片的第二段丢失。样式表的两段都已到达，能立刻交给上层吗？关键在于两份内容共用一个读指针，还是各自推进。

<DeliveryLab />

默认画面停在后续数据已经到达的时刻。点“播放”从第一块开始看。图中每块 100 字节，颜色和文字分别标出缺失、等待与可读。

## 缺口怎样挡住后面的字节

TCP 提供可靠、有序的字节流。这里把每个区间当作逻辑数据块，忽略 HTTP 编码和加密开销。假设把接收方期望的第一个字节编号简化为 0，一条连接上按以下次序发送四段数据。每段占 100 字节，区间左闭右开。

| 数据块 | TCP 字节区间 | 内容 | 到达情况 |
| --- | --- | --- | --- |
| A₁ | [0, 100) | 图片开头 | 到达 |
| A₂ | [100, 200) | 图片结尾 | 丢失 |
| B₁ | [200, 300) | 样式表开头 | 到达 |
| B₂ | [300, 400) | 样式表结尾 | 到达 |

TCP 能缓存后到的数据，甚至可以向发送方报告哪些不连续的区间已经收到。但对于正常的流式读取，交付完偏移 0 到 99 的 100 个字节就停住了。接收方 HTTP/2 实现得等缺口补上，才能从这一条字节流继续取出后面的帧。

这就是这里所说的**传输层队头阻塞**（Head-of-Line Blocking，HOL）。即使 HTTP/2 给图片和样式表分配了不同的流 ID，TCP 对这层含义也一无所知。

## 换一个丢失位置，结论会变吗？

在 HTTP/3 一侧，A 和 B 各用一条 QUIC 流。每条流都从自己的偏移 0 开始。回到上面的动画，先猜 B₁ 能不能读，再选择丢失 A₂、A₁ 或 B₁，最后点“补齐缺口”。

图中“可读”指字节已连续到达，可以向上交付。“等待”表示已经到达，却缺少同一有序序列的前缀。这里假设每块单独装包、其余块均已到达、HTTP 头部已解码，忽略调度与拥塞窗口变化。

- **丢 A₂** 时，QUIC 可以交付 B₁ 和 B₂。B 流的偏移从 0 连续增长。
- **丢 A₁** 时，A₂ 虽然到了，仍需等待。流内有序交付依然成立。
- **丢 B₁** 时，两边的 B₂ 都得等。此时单看 B，并不能看出两种传输的差异。

## 哪些情况下两条 QUIC 流仍会一起慢？

一个 QUIC 包可以装多条流的帧。若丢失的包同时携带 A₁ 和 B₁，两条流都会出现缺口。即使只损失 A，发送端调整拥塞窗口也可能推迟 B 的后续发送。应用层还可能要求先读完一个资源再处理另一个资源。

因此，观察到两个请求一起变慢，并不足以证明存在跨流有序交付阻塞。先看缺口在哪一条流，再看另一条流的数据有没有真的到达。

## 在 LQUIC 中观察流内等待

要在代码里找到队头阻塞的边界，先问一个具体问题。**收到 B₁ 时，程序从哪个变量知道下一字节该从哪里读？** 用流 0 表示图片、流 4 表示样式表，沿着一个 STREAM 帧找两次。

[internal/transport/connection.go · L908–920](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L908-L920)

~~~go
st, err := c.getOrOpenPeerReceiveStreamLocked(x.StreamID)
if err != nil {
	return err
}
if level == tlsquic.LevelEarly {
	st.MarkEarlyData()
}
if err := st.Receive(x.Offset, x.Data, x.Fin); err != nil {
	if errors.Is(err, streams.ErrStreamReset) {
		return nil
	}
	return err
}
~~~

第一次找的是流对象。`x.StreamID` 决定交给哪条流，`x.Offset` 决定放到那条流的哪个位置。B₁ 在前面的 TCP 例子中从 200 开始，在这里却带着流 4 的偏移 0。不同流即使都写偏移 0，也不会互相覆盖。

[internal/streams/streams.go · L319–326](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L319-L326)

~~~go
n := s.buffer.read(s.readOffset, p)
if n == 0 {
	if s.finalSize != nil && s.readOffset == *s.finalSize {
		return 0, io.EOF, false
	}
	return 0, ErrWouldBlock, false
}
s.readOffset += uint64(n)
~~~

第二次找的是每个对象自己的 `s.readOffset`。若应用已经读完 A₁，流 0 的读指针停在 100。此时 B₂ 先于 B₁ 到达，流 4 虽然缓存了 100 字节，读指针仍在 0，底层读取会得到 `ErrWouldBlock`。等 B₁ 到达，流 4 的连续范围扩展为 [0, 200)，用足够大的切片就有机会一次取走这 200 字节。流 0 的指针没有参与这次判断。

这里看到的是内部重组器的即时返回值。上层阻塞式读取可以等数据到来再重试，因此应用可能只观察到 `Read` 暂时没有返回。

在[练习目录](./why#第一次运行-lquic)执行以下测试。

```sh
go test -count=1 -v -run '^TestReassemblySparseAlternatingBytes$' ./internal/streams
```

打开 [reassembly_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L11)。测试先逆序放入奇数位置的字节，包括最后一个字节以及结束标志 FIN。缓存已占用一半，偏移 0 却仍然缺失。此时读取返回 `ErrWouldBlock`。补齐偶数位置，读取才会得到完整的原始字节序列。

[internal/streams/reassembly_test.go · L22–32](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L22-L32)

~~~go
for i := size - 1; i >= 1; i -= 2 {
	if err := s.Receive(uint64(i), want[i:i+1], i == size-1); err != nil {
		t.Fatal(err)
	}
}
if len(s.buffer) != size/blockSize || m.BufferedBytes() != size/2 {
	t.Fatal(len(s.buffer), m.BufferedBytes())
}
if _, err := s.Read(make([]byte, size)); !errors.Is(err, ErrWouldBlock) {
	t.Fatal(err)
}
~~~

留意两个独立的断言。一个数已经占用的空间，一个检查从当前指针出发能不能读。如果只断言最后的完整内容，就漏掉了“缺口还在时过早交付”这个错误。

这个测试隔离了**单流重组**。网页实验额外比较了两条流，二者观察的层次不同。

::: details 自测 · 最后一个字节和 FIN 已经到达，能否立即向应用返回 EOF？
还要确认此前的所有字节都已连续交付。FIN 告诉接收方最终大小，不能自动补上缺失区间。这里假设流正常结束，没有重置。
:::

**讨论题**　如果调度器每次都把两条流的开头放进同一个包，这会怎样影响弱网下的小请求？

[参考 TCP 的服务模型](https://www.rfc-editor.org/rfc/rfc9293.html#section-2.2) · [QUIC 流的发送与接收](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2)

流 4 可以继续读，流 0 的图片却仍不完整。下一节从发送端看，[QUIC 怎么发现缺口、补发并避免重复交付](./reliability)？
