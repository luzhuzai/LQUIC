# HTTP/2 与 HTTP/3 的队头阻塞和帧格式

[上一课](../source/concurrency)追到 QUIC 流把可读字节交给应用。现在把应用换成 HTTP，从接收端反推这些字节何时才能被利用。

同一连接上有两个请求 A、B。A 的响应体是图片，B 的响应体只有三个字节 `abc`。发送端已经把 B 全部写出，接收端也抓到了对应的包。**还缺什么条件，B 的处理程序才能读到 `abc`？**

## 同一个缺口，TCP 和 QUIC 分别挡住谁

在 HTTP/2 中，HTTP 帧头明确标识所属流。把不同流的帧依次写入 TLS 和 TCP 后，TCP 只认识一条连续的字节序列。假设 A 的数据占这条序列中的一段，B 的帧跟在后面。A 所在区间有缺口时，TCP 可以缓存 B，却不能把 B 单独越过缺口交给上层。HTTP/2 在看到流标识以前就被挡住了。

HTTP/3 把请求映射到独立的 QUIC 双向流。设 A 用流 0，B 用流 4。B 在流 4 上有自己的偏移，连续性只在本流内判断。假设 B 的响应头已经解码，它的正文也连续到达，A 的缺口就不会挡住 B 的读取。

| 接收端需要什么 | HTTP/2 | HTTP/3 |
| --- | --- | --- |
| 确定帧属于哪个流 | 读 9 字节帧头里的流 ID | 从当前 QUIC 流取得上下文 |
| 确定帧有多长 | 帧头中的 24 位长度 | 两个变长整数分别编码类型和长度 |
| 给发送方增加正文额度 | HTTP/2 的流和连接窗口，底层另有 TCP 窗口 | QUIC 的流和连接流控 |
| 还原压缩字段 | HPACK | QPACK，允许显式约束阻塞流数量 |

如果同一个 QUIC 包带了两条流的关键字节，丢掉它仍然会让两个响应都等。若 B 的响应头引用了尚未到达的动态表项，还会有[压缩层依赖](./qpack)。在[队头阻塞实验](../basics/tcp)中先排除这两个额外因素。

<AppFigure kind="comparison" />

## 把 B 的正文写到线上

在流 4 已写好 HTTP/3 响应头的前提下，下一帧的内容可以是 `00 03 61 62 63`。这里 `00` 表示 DATA，`03` 只计算后面三字节载荷。整个 HTTP 帧占流内五字节。外层 STREAM 帧可以拆开这五字节，也可把它和相邻 HTTP 帧一起发送。

如果正文从 63 字节增长到 64，最短长度编码会从 `3f` 变为 `40 40`。此时正文多了一个字节，帧总长却从 65 增至 67。这个差值来自 QUIC 变长整数的高两位长度标记。

## DATA 的类型和长度如何写入、读回

跟踪 `http3.writeFrame`。写入类型后才写载荷长度，编码数据中没有 HTTP 流 ID 参数。调用者已经把正确的流以 `io.Writer` 形式传进来了。

[http3/framing.go · L63–77](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/framing.go#L63-L77)

~~~go
buf, err := wire.AppendVarInt(dst, typ)
if err != nil {
	return err
}
buf, err = wire.AppendVarInt(buf, uint64(len(payload)))
if err != nil {
	return err
}
if len(payload) <= inline {
	return writeAllHTTP3(w, append(buf, payload...))
}
if err = writeAllHTTP3(w, buf); err != nil {
	return err
}
return writeAllHTTP3(w, payload)
~~~

对 `abc`，两次 AppendVarInt 产生 `00 03`，随后把正文追加到同一缓冲中写出。此版本的 `inline` 为 1024，超过它就分开写头和载荷，避免为了拼接而复制大正文。**1024 是本地优化分界，63/64 是编码分界**，两者影响的对象不同。一次写入成功也不保证只生成一个 UDP 数据报。

再看反方向。若一次只读到 `40`，解析器能预测还差一个字节，却不能提前返回长度 64。

[http3/framing.go · L22–38](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/framing.go#L22-L38)

~~~go
func readVarint(r io.Reader) (uint64, error) {
	var data [8]byte
	if _, err := io.ReadFull(r, data[:1]); err != nil {
		return 0, err
	}
	n := 1 << (data[0] >> 6)
	if n > 1 {
		if _, err := io.ReadFull(r, data[1:n]); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, err
		}
	}
	v, _, err := wire.ParseVarInt(data[:n])
	return v, err
}
~~~

`data[0] >> 6` 提取两位标记，左移得到 1、2、4 或 8。`io.ReadFull` 会跨越底层短读。已经读到前缀后却读不到余下字节，函数把这种 EOF 作为截断处理，避免误判成帧与帧之间的正常流结束。

## 怎样证明两种写法得到相同帧

下方测试把帧类型设为 PRIORITY_UPDATE 的请求变体，借用同一通用帧编解码路径。它在 63/64、1024/1025 和 16383/16384 附近取样，同时把底层每次可接受的字节数限制为 3 或 65536。

[http3/framing_test.go · L30–44](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/framing_test.go#L30-L44)

~~~go
if maxWrite >= 65536 {
	want := 1
	if n > 1024 {
		want++
	}
	if w.writes != want {
		t.Fatalf("%d bytes: %d writes, want %d", n, w.writes, want)
	}
}
if typ, err := readVarint(&w); typ != framePriorityUpdateRequest || err != nil {
	t.Fatal(typ, err)
}
if size, err := readVarint(&w); size != uint64(n) || err != nil || !bytes.Equal(w.Bytes(), payload) {
	t.Fatal(size, n, err)
}
~~~

先预测 1025 字节且底层可一次收全时的写调用数。接着把上限改成 3。第二种情形下写次数会随短写增加，所以测试只在第一种情形断言两次写。两种情形最终都要重新读回类型和长度并核对每个载荷字节。这样才能把编码正确性和写入优化分开检验。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestFrameWriteBoundaries`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/framing_test.go#L22)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestFrameWriteBoundaries$' ./http3
~~~

**核对依据**　[RFC 9113 §4.1](https://www.rfc-editor.org/rfc/rfc9113.html#section-4.1) · [RFC 9114 §2](https://www.rfc-editor.org/rfc/rfc9114.html#section-2) · [RFC 9114 §7.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.1) · [RFC 9204 §2.1.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1.2) · [http3/framing.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/framing.go)

帧头能告诉我们该读多少字节，却没有说明能否使用动态压缩。先沿[单向控制流](./control)找出对端声明能力的位置，再回到请求流。
