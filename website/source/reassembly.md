# 乱序 STREAM 数据如何恢复连续读取

[丢包回放](./retransmit)里，包号从 3 换成 7，EF 却始终在流偏移 4。接收方用这个偏移判断要在哪里补洞，也用它决定一份迟到的副本可否丢弃。

先收到偏移 1,048,576 的一个字节，是否需要立即分配一整段连续内存？若接收额度允许，重组层可以只保存被触及的块，同时在流控层记录最高结束偏移。这是两本不同的账。

[internal/streams/reassembly.go · L12–25](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly.go#L12-L25)

~~~go
const blockSize = 1024

type receiveBlock struct {
	data    [blockSize]byte
	present [blockSize / 64]uint64
	count   int
	// A nonnegative start represents one contiguous interval. Only a
	// second disjoint interval requires the per-byte presence bitmap.
	start int
}

var receiveBlocks = sync.Pool{New: func() any { return new(receiveBlock) }}

type reassembly map[uint64]*receiveBlock
~~~

## 从偏移找到块

本版本每块 1024 字节。用偏移整除 1024 得到块号，取余得到块内位置。上例落在块 1024 的位置 0。一个连续区间可以用起点和计数表示。块内出现分离片段时，present 的 16 个 64 位整数能覆盖 1024 个字节位置。位图字段本身已经在结构体内。

## 先验证，再写入

Receive 先检查接收限制，裁掉已被应用消费的前缀，调用 buffer.check 统计新字节并检查仍在缓冲的重叠内容。通过单流和共享预算检查后才记录并写入。读操作从 readOffset 连续推进，遇到第一个空洞停止。

下方测试倒序填入奇数位置，连最后一个字节和 FIN 都已送达，第一次 Read 仍返回 ErrWouldBlock。随后注入一个末尾冲突的覆盖片段。检查失败时，前面的缺口也不应被部分填上。最后填入偶数位置，确认内容和缓冲回收。

## 逐行走过一次补洞和一次迟到

在[丢包实验](./retransmit)的 ACK 6 分支，应用读过 ABCD，`readOffset = 4`。缓冲区中是 GH、IJ、KL，分别从 6、8、10 开始。此时已经见过的最高结束偏移为 12，但缓冲量只有 6 字节，可立即读出的字节数却是 0。三项分别回答流控、内存和可读性问题。

[internal/streams/streams.go · L246–263](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L246-L263)

~~~go
if err := s.manager.receiver.CheckData(s.id, end, fin); err != nil {
	return err
}
if offset < s.readOffset {
	drop := min(uint64(len(data)), s.readOffset-offset)
	offset += drop
	data = data[drop:]
}
added, err := s.buffer.check(offset, data)
if err != nil {
	return err
}
if s.receivedUnique+added > s.manager.config.MaxStreamBufferedBytes {
	return ErrBufferLimit
}
if added > 0 && !s.manager.reserveBuffer(added) {
	return ErrBufferLimit
}
~~~

先看 PN 7。它的 `offset=4`，数据是 EF，裁剪分支不执行。`check` 报告新增两字节，单流用量从 6 变到 8 之前还必须取得[共享预算](./concurrency)。真正写入后，下面的比较决定是否唤醒等待读取的一方。

[internal/streams/streams.go · L270–279](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L270-L279)

~~~go
if added > 0 {
	if s.buffer == nil {
		s.buffer = smallReassemblies.Get().(reassembly)
	}
	s.buffer.put(offset, data)
	s.receivedUnique += added
	if offset <= s.readOffset {
		s.signalReadable()
	}
}
~~~

原先 GH 的起点大于 4，不能消除缺口。现在 EF 起点等于 4，连续区间一下延伸到 12。让调用方提供足够大的切片，下一次读取返回 `EFGHIJKL`。

[internal/streams/streams.go · L319–327](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L319-L327)

~~~go
n := s.buffer.read(s.readOffset, p)
if n == 0 {
	if s.finalSize != nil && s.readOffset == *s.finalSize {
		return 0, io.EOF, false
	}
	return 0, ErrWouldBlock, false
}
s.readOffset += uint64(n)
connLeft, streamLeft := s.recordConsumedLocked()
~~~

再送原包 PN 3。虽然它在包号层是首次到达，流层看见 `offset=4, readOffset=12`，计算 `drop=min(2,12−4)=2`，两字节全被裁掉。没有新数据，也没有 FIN，接下来的底层读取会返回 `ErrWouldBlock`。若事先收到最终大小为 12 的有效 FIN，读到尽头再读才会得到 EOF。

<EngineeringFigure kind="reassembly" />

**纸上练习。** 把应用每次读取的上限缩成三字节。补洞后第一次只读 EFG，偏移变成 7，剩余五字节仍占预算。此时即使再送一份 EF，下次读出的也是 HIJ，再下一次才能读到 KL。这解释了为何一次 Read 返回的长度可以跨越网络上的帧边界。

若改动回放测试，留意 `deliver` 每收一包只调用一次 Read。只缩短缓冲区会让 KL 在最后一次断言时还留在流中。需要在最终检查前反复读取到 `ErrWouldBlock`，把每次读出的字节加到结果中。中间步骤的输出也会随之改变。

## 让奇数位置先到，核对读取与释放 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestReassemblySparseAlternatingBytes`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L11)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestReassemblySparseAlternatingBytes$' ./internal/streams
~~~

重组器只负责收到字节之后的事。若缺失的 EF 一直不来，静默的网络如何触发新一次发送？回到[第 90 ms 的定时器](./timers)看一次完整唤醒。

**核对依据**　[internal/streams/streams.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L195) · [internal/streams/reassembly.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly.go) · [RFC 9000 §4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5)
