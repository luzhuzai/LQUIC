# 流里的字节先后到达，应用从哪里开始读？

[上一节的网页](./page)引用了四个脚本。现在把其中一个响应简化成八字节 `ABCDEFGH`，只观察承载这段内容的单向字节序列，先忽略 HTTP 帧头。对发送方而言字符串已经完整写入。对接收方而言，知道内容有多长、已经收到几字节、现在能读几字节，是三个不同问题。

<BasicFigure kind="bytes" />

## 先用下标定位，再看是否连续

**偏移**是某个字节距这条流起点的距离，从 0 开始。C 的偏移为 2。写 `[2,4)` 表示包含偏移 2 和 3，不包括偏移 4，长度为 `4−2=2`。用区间描述，读起来就不必猜“第几个字节”从几开始数。

下面逐步记下接收状态，假设应用到第四步才第一次调用 Read。

| 事件 | 已知最终大小 | 尚未读走的字节数 | 从当前位置可读 |
| --- | --- | --- | --- |
| EFGH 到达，同时带 FIN | 8 | 4 | 0 |
| AB 到达 | 8 | 6 | 2 |
| CD 到达 | 8 | 8 | 8 |
| 取走 ABC | 8 | 5 | 5 |
| 取走 DEFGH | 8 | 0 | 0，随后读到 EOF |

第一行最容易误解。FIN 位于偏移 4、长度 4 的片段上，所以最终大小是 8。它只说明这个方向到哪里结束，没说偏移 0 到 3 都到了。只要前面的字节还缺失，应用就不能把 E 当成第一个字节。

## 在 Go 里找到表中的读指针

在 LQUIC 的内部流对象里，`Read` 会进入 `ReadWithCredit`。这里先关注非空读取缓冲、流正常打开并且没有被重置的路径。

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

把第一行表格代进去。`s.readOffset` 还是 0，缓冲从 0 开始找不到连续内容，因此 `n=0`。最终大小是 8，和当前位置不同，底层返回 `ErrWouldBlock`。这让上层有机会等下一批数据，应用看到的也可能只是读取尚未返回。

到了第四行，调用者传入一个长度为 3 的切片，`n=3`，读指针变成 3。先前的 AB 和 CD 分两次到，却可以一次取出 ABC。**一次 Read 能读多少，取决于当前有多少连续数据可读，以及传入切片的长度。** 正常读完最后五字节后，再用非空缓冲读取，最终大小与读指针相等，才走到 `io.EOF`。

## 把一个缺口增加到很多个

在[固定快照](./why#第一次运行-lquic)的根目录运行下面的测试。它让所有奇数偏移先到，形成许多空洞。虽然最后一个字节已经到了，起点 0 仍然空着。

~~~sh
go test -count=1 -v -run '^TestReassemblySparseAlternatingBytes$' ./internal/streams
~~~

[internal/streams/reassembly_test.go · L45–52](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L45-L52)

~~~go
for i := size - 2; i >= 0; i -= 2 {
	if err := s.Receive(uint64(i), want[i:i+1], false); err != nil {
		t.Fatal(err)
	}
}
got, err := io.ReadAll(s)
if err != nil || !bytes.Equal(got, want) || m.BufferedBytes() != 0 || len(s.buffer) != 0 || m.Consumed() != size {
	t.Fatal(len(got), err, m.BufferedBytes(), len(s.buffer), m.Consumed())
~~~

测试倒序补齐偶数位置，然后读取全部数据，检查内容、缓冲用量和已消费计数。这个实验把八字节的例子扩大了，也多验证了内存回收。

## 两个响应共用读指针会怎样

假设刚才缺少 CD 的是图片，样式表却已全部到达。接下来决定页面能否继续处理样式表的，是它们是否用同一个位置判断可读。去[队头阻塞实验](./tcp)观察同一个缺口怎样影响两种传输方式。

[QUIC 的流数据顺序 · RFC 9000 §2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2) · [最终大小 · §4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5)
