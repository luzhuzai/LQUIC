# 何时借用切片，何时必须复制

[分配剖析](./allocation)能定位哪些调用创建了对象。一处复制能不能省掉，还要看调用方和接收方最后一次使用这块内存的时间。

Go 的切片赋值不会复制底层数组。把切片交给另一个对象前，先回答“下一次谁能覆盖这段内存”。这比计算 append 的次数更重要。

[internal/wire/header.go · L12–21](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L12-L21)

~~~go
func ParseHeader(src []byte, shortDCIDLen int) (Header, int, error) {
	h, n, err := ParseHeaderView(src, shortDCIDLen)
	if err == nil && h.Form == ShortHeader {
		h.DestConnID = append([]byte(nil), h.DestConnID...)
	}
	return h, n, err
}

// ParseHeaderView borrows only the short DCID for the duration of input
// processing. Callers retaining a route must copy that field first.
~~~

## 两种解析结果的有效期

若只在当前批次查路由，短头 DCID 可以暂时借用输入。若要在数据报归还后仍保存它，需要独立持有字节。ParseHeader 在短头成功时复制 DCID，ParseHeaderView 则明确要求调用者承担持有责任。

在发送侧，只把 StreamFrame 结构体拷贝一份也可能共享 Data。原帧被 ACK 后归还到池，探测帧仍可能需要其内容。下方测试用 Detach 让副本独立，反复复用缓冲后再核对数据。

## 追加 3 字节为什么可能改坏相邻数据

令原数组保存 abcdef，第一段视图只包含 abc，但容量仍允许扩展到 6。若直接追加 ghi，就可能把相邻的 def 覆盖成 ghi。测试要求扩展后视图得到 abcghi，原数组仍是 abcdef。使用完整切片表达式限制容量能防止部分追加覆盖，却阻止不了原数组本身被写入。

<EngineeringFigure kind="copy" />

改动后同时比较分配数和字节正确性。少分配一次却延长了大块缓冲存活时间，峰值内存可能反而更高。

## 把一次扩容追到两条恢复记录

先设一个约束。某块可归还池的内存，同一时刻只应有一个负责释放它的持有者。应用把数据交给发送队列后可能立刻改写自己的切片，所以队列需要先取得稳定的内容。数据从队列移到发送记录，可以直接转交这块内存。若探测包和原包都要保留记录，就不能再只靠转交。

[internal/wire/stream_buffer.go · L13–22](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/stream_buffer.go#L13-L22)

~~~go
func streamStorage(n int) ([]byte, bool) {
	switch {
	case n < 512 || n > largeStreamBlockSize:
		return make([]byte, n), false
	case n <= streamBlockSize:
		return streamBlocks.Get().(*[streamBlockSize]byte)[:n], true
	default:
		return largeStreamBlocks.Get().(*[largeStreamBlockSize]byte)[:n], true
	}
}
~~~

跟踪一个 1200 字节的例子。第一次取到的块容量为 1536 字节，有 336 字节可扩展。假如数据仍由队列独占，追加 300 字节就能原地完成，追加 400 字节却需要 1600 字节，要转到 4096 字节那一档。

[internal/wire/stream_buffer.go · L32–44](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/stream_buffer.go#L32-L44)

~~~go
// ExtendOwned appends only to an exclusively queued frame, before sending.
func (f *StreamFrame) ExtendOwned(b []byte) {
	n := len(f.Data) + len(b)
	if f.pooled && n <= cap(f.Data) {
		f.Data = append(f.Data, b...)
		return
	}
	dst, pooled := streamStorage(n)
	copy(dst, f.Data)
	copy(dst[len(f.Data):], b)
	f.ReleaseData()
	f.Data, f.pooled = dst, pooled
}
~~~

原地追加需要 `f.pooled` 和容量条件同时成立，还依赖调用方满足“队列独占”的约定。回到 `abc` 的例子，这个视图并未标明来自独占池块，所以即使容量足够仍会复制。走扩容分支时要先把前缀和后缀写到新块，再释放旧块，最后替换描述切片的字段。

[internal/wire/stream_buffer.go · L62–67](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/stream_buffer.go#L62-L67)

~~~go
func (f *StreamFrame) Detach() {
	if f.pooled {
		f.Data = append([]byte(nil), f.Data...)
		f.pooled = false
	}
}
~~~

`probe := f` 会复制指针和 `pooled` 标志。此时若两份记录都能把同一个地址归还给池，后续使用者就可能互相覆盖。`probe.Detach()` 在池块分支复制出独立字节并清除标志。普通非池切片不会在这里自动深拷贝，仍要遵守原有的读写约定。

[internal/wire/stream_buffer_test.go · L15–29](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/stream_buffer_test.go#L15-L29)

~~~go
f.OwnData(bytes.Repeat([]byte{7}, 1200))
probe := f
probe.Detach()
f.ExtendOwned(bytes.Repeat([]byte{1}, 400))
if !f.pooled || cap(f.Data) != largeStreamBlockSize || len(f.Data) != 1600 || !bytes.Equal(f.Data[:1200], probe.Data) {
	t.Fatal("oversized append")
}
for range 100 {
	var g StreamFrame
	g.OwnData(make([]byte, 1200))
	g.ReleaseData()
}
if !bytes.Equal(probe.Data, bytes.Repeat([]byte{7}, 1200)) {
	t.Fatal("probe aliases pool")
}
~~~

测试把副本留在手里，再让原帧扩容，随后反复获取、归还旧尺寸的块。正确结果是副本仍由 1200 个值为 7 的字节组成。反复复用增加了暴露错误的机会，无法保证每次拿到同一个地址。代码审查还要沿 ACK、丢包和放弃发送三个出口逐一检查谁负责归还。

## 检查共享视图和探测副本是否被覆盖 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestStreamDataOwnership`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/stream_buffer_test.go#L8)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestStreamDataOwnership$' ./internal/wire
~~~

即使字节正确、分配下降，CPU 也可能仍忙在其他路径。下一篇选择一个能单独复现的热点，用 [pprof 看恢复闹钟查询](./cpu)与维护在途记录的成本如何分开。

**核对依据**　[internal/wire/header.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L12) · [internal/wire/stream_buffer_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/stream_buffer_test.go) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2147)
