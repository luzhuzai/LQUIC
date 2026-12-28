# 多路复用模拟器，分别推进两条流

在[流量控制实验](./flow)里，A 与 B 竞争同一份连接额度。现在假设两条流都获准发送，并且每条流的数据都单独装包，单看乱序如何影响交付。

A 和 B 各有三段连续数据。下标表示**流内片段序号**，每段长度相同。点击一块模拟收到该段。绿色代表已形成连续可交付前缀，黄色代表字节在缓存里等待前缀补齐。

<Lab mode="mux" />

## 先制造一道缺口

点击“A 有缺口”。A₂ 先到，B 的三段随后连续到达。此时 B 已经可以全部交付。点击 A₀，A₂ 仍需等待。再点 A₁，接收端一次就能把连续前缀推进到 A₂ 末尾。

重置后先点击 B₂、A₁、B₁、A₀。现在 A₀ 和 A₁ 可读，B 仍无任何连续前缀。B₀ 到达时 B 的三个片段一起变绿。试着算出每一步各流的第一个缺失偏移。

## 与真实传输的差别

图中每段只到达一次，没有重复、重叠、流重置或应用读取。可读表示曾达到交付条件。调度、路径和拥塞预算仍可共享。若想比较一条 TCP 字节流中另一份响应被阻塞的情况，请回看[第一部分实验](../basics/tcp)。

## 把每段换算成真实偏移

设 A、B 分别为客户端发起的双向流 0、4，每段恰好两字节。A₂ 的下标 2 对应流 0 偏移 4。对 A 而言，收到它只说明 `[4,6)` 存在。对 B 而言，偏移 0 仍是一个全新的起点。包号如何分配都不会改变下面的判定。

| 到达顺序 | A 已形成的连续前缀长度 | B 已形成的连续前缀长度 |
| --- | --- | --- |
| B₂、A₁、B₁ | 0 | 0 |
| 再到 A₀ | 4 | 0 |
| 再到 B₀ | 4 | 6 |
| 最后到 A₂ | 6 | 6 |

## 在 Go 里找到阻塞的作用范围

[帧分派](../source/udp)先按流 ID 找到各自的流对象。一次读取只对该流的 `buffer` 与 `readOffset` 生效。下面按块查找当前所需的位置。

[internal/streams/reassembly.go · L133–150](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly.go#L133-L150)

~~~go
func (r reassembly) read(offset uint64, p []byte) int {
	written := 0
	for written < len(p) {
		k := offset / blockSize
		b := r[k]
		if b == nil {
			break
		}
		start := int(offset % blockSize)
		end := min(start+min(blockSize, len(p)-written), blockSize)
		pos := start
		if b.start >= 0 && start == b.start {
			pos = min(end, start+b.count)
			b.start = pos
		} else {
			if !b.has(start) {
				break
			}
~~~

即使块 0 已经存在，A₂ 先到时也只有块内 4、5 两字节有效。从 0 读，`b.has(0)` 为假，立刻停住。此处的 `break` 只结束本次读取循环。换一条流调用时，它能从自己的块 0 继续。若两条流共享的接收预算耗尽，后来的字节仍可能无法入缓冲，见[并发预算](../source/concurrency)。

下方测试进一步允许重叠与截断。对照图时应比较每一步交付的前缀，不要把图中的绿色块数当作当前内存占用。

## 验证重叠数据与截断后的连续前缀 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestReassemblyRandomOverlapAndTruncation`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L56)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestReassemblyRandomOverlapAndTruncation$' ./internal/streams
~~~

**核对依据**　[RFC 9000 §2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2) · [internal/streams/reassembly.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly.go)

前面通过控制到达次序直接看到了流的状态。实际抓包时，哪些状态能从线上的字节直接看出来？回到 [Wireshark 的 Initial 样本](./wireshark)验证。
