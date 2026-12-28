# QPACK 静态表、动态表与解码等待

同一站点连续发起请求，每次都要写 `:authority: www.example.com`。若只传一次完整字段，以后都发索引，接收端怎样知道“索引 0”究竟指向谁？如果载有索引的请求先到，等待的代价由谁控制？

## 静态命中与动态插入各要付出什么

静态表由规范预先定义，例如索引 17 对应 `:method: GET`。若只匹配了字段名，可以只引用名称，再发送字面量值。两种方式都不需要先收到别的流。动态表则由一个方向的编码器更新，另一端解码器维护对应副本。每个方向单独协商，默认最大容量是 0。

表项占用按还原后的字段名长度加值长度再加 32 字节计算。`:authority` 占 10 字节，`www.example.com` 占 15 字节，表项占 57 字节。`:path` 和 `/sample/path` 再占 49 字节。所以容量 64 无法同时保存这两项，Huffman 编码即使能缩短线上数据也不会改变这个结论。下面的例子给出 220 字节空间。

## 四个字节如何指向两个字段

采用 [RFC 9204 附录 B.2](https://www.rfc-editor.org/rfc/rfc9204.html#appendix-B.2) 的输入。编码器流先设置容量 220，再插入上述两项，依次取得绝对索引 0 和 1。请求流 4 上的字段段是 `03 81 10 11`。两条流可以乱序交付，所以字段段需要声明自己的依赖。

| 字节 | 解码过程 |
| --- | --- |
| `03` | 编码后的 Required Insert Count 为 3。在本例还原为 2，表示至少需要两次插入 |
| `81` | 符号位为 1，Delta Base 为 1，因此 Base 等于 `2 − 1 − 1 = 0` |
| `10` | Post-Base 索引 0，绝对索引 `Base + 0 = 0`，取出 :authority |
| `11` | Post-Base 索引 1，绝对索引 `Base + 1 = 1`，取出 :path |

为什么第一字节要绕一步？绝对插入计数会一直增长，但有限容量只允许引用一定范围的表项。QPACK 对非零计数采用取模加一的编码，零保留给不依赖动态表的字段段。

<AppFigure kind="qpack" />

## 代入 LQUIC 的计数恢复算法

[internal/qpack/decoder.go · L360–379](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/decoder.go#L360-L379)

~~~go
func requiredInserts(encoded, inserted, maxEntries uint64) (uint64, error) {
	if encoded == 0 {
		return 0, nil
	}
	full := 2 * maxEntries
	if encoded > full {
		return 0, errIndex
	}
	upper := inserted + maxEntries
	required := upper - upper%full + encoded - 1
	if required > upper {
		if required <= full {
			return 0, errIndex
		}
		required -= full
	}
	if required == 0 || required > maxInt {
		return 0, errIndex
	}
	return required, nil
~~~

`maxEntries` 取协商的最大容量除以 32 向下取整，得到 6，`full` 为 12。若本地已插入两次，`upper = 8`，代入得 `8 − 8%12 + 3 − 1 = 2`。若字段段先到，本地插入次数是 0，`upper = 6`，结果仍为 2。两种到达顺序对依赖的解释一致，但只有前者可以立即查表。

[internal/qpack/decoder.go · L251–266](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/decoder.go#L251-L266)

~~~go
required, err := requiredInserts(encoded, d.table.inserted, d.capacity/32)
if err != nil || d.closed {
	d.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return nil, ErrCanceled
}
base := required + delta
if b&0x80 != 0 {
	if required <= delta {
		d.mu.Unlock()
		return nil, errIndex
	}
	base = required - delta - 1
}
~~~

`b & 0x80` 选中了减法分支。先检查 `required > delta` 再减，可以避免无符号整数下溢。Base 有了以后，还要按字段表示区分两种动态索引。

[internal/qpack/decoder.go · L417–428](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/decoder.go#L417-L428)

~~~go
if static {
	f, err = staticField(i)
} else {
	abs := base - i - 1
	if post {
		abs = base + i
	}
	if abs >= required {
		return nil, errIndex
	}
	d.mu.Lock()
	f, err = d.table.at(abs)
~~~

普通相对索引从 Base 前一个位置向回数，Post-Base 从 Base 开始向前加。若算出的绝对索引大于等于 `required`，声明的依赖已不足以覆盖引用，不能等待更多插入来“修好”这个字段段。

## 怎样检验反馈和等待

[internal/qpack/qpack_test.go · L48–64](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/qpack_test.go#L48-L64)

~~~go
decode(0, "0000 510b 2f69 6e64 6578 2e68 746d 6c", HeaderField{Name: ":path", Value: "/index.html"})
feedEncoder(t, d, vector("3fbd01 c00f 7777 772e 6578 616d 706c 652e 636f 6d c10c 2f73 616d 706c 652f 7061 7468"))
auth := HeaderField{Name: ":authority", Value: "www.example.com"}
decode(4, "0381 10 11", auth, HeaderField{Name: ":path", Value: "/sample/path"})
feedEncoder(t, d, vector("4a63 7573 746f 6d2d 6b65 790c 6375 7374 6f6d 2d76 616c 7565"))
if err := d.Cancel(8); err != nil {
	t.Fatal(err)
}
feedEncoder(t, d, vector("02"))
decode(12, "0500 80 c1 81", auth, HeaderField{Name: ":path", Value: "/"}, HeaderField{Name: "custom-key", Value: "custom-value"})
feedEncoder(t, d, vector("810d 6375 7374 6f6d 2d76 616c 7565 32"))
if d.table.size != 215 || d.table.oldest() != 1 || d.table.inserted != 5 {
	t.Fatalf("table=%+v", d.table)
}
if got, want := reply.Bytes(), vector("01 01 84 01 48 01 8c 01"); !bytes.Equal(got, want) {
	t.Fatalf("decoder stream %x, want %x", got, want)
}
~~~

先找到流 4 的输入和期望字段，再看反馈字节。`84` 是流 4 的字段段确认，`48` 是流 8 的流取消。前者表明字段段已处理，后者释放该流不再需要的引用。反馈中的 `01` 是本实现发送的插入计数增量。测试还核对五次插入后的表大小为 215、最老绝对索引为 1，说明淘汰不会让编号重新从零开始。

这个用例先送插入再解码，不能单独验证乱序等待。再看 `TestBlockedSectionAndCancel`，它把阻塞预算设为一，让流 4 等待 `x: y` 的插入，并确认等待登记已完成。

[internal/qpack/qpack_test.go · L99–117](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/qpack_test.go#L99-L117)

~~~go
if _, err := d.Decode(8, vector("0280 10"), nil); err == nil {
	t.Fatal("blocked stream limit not enforced")
}
if cancel {
	close(abort)
} else {
	feedEncoder(t, d, vector("3f61 41 78 01 79"))
}
select {
case err := <-result:
	if cancel && !errors.Is(err, ErrCanceled) || !cancel && err != nil {
		t.Fatalf("cancel=%t: %v", cancel, err)
	}
case <-time.After(time.Second):
	t.Fatal("blocked section did not wake")
}
if len(d.blocked) != 0 {
	t.Fatal("blocked stream leaked")
}
~~~

流 8 也要等待时应被拒绝。随后测试分别尝试取消流 4 和补齐插入，前者应返回 `ErrCanceled`，后者应解出字段，两者都必须清空阻塞记录。实际编码器遇到预算已满时，应避免新增可能阻塞的流，例如改用字面量，或只引用已知对端收到的表项。

~~~sh
go test -count=1 -v -run '^TestBlockedSectionAndCancel$' ./internal/qpack
~~~

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestRFC9204AppendixB`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/qpack_test.go#L38)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestRFC9204AppendixB$' ./internal/qpack
~~~

**核对依据**　[RFC 9204 §2.1](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.1) · [RFC 9204 §2.2](https://www.rfc-editor.org/rfc/rfc9204.html#section-2.2) · [RFC 9204 §4.5](https://www.rfc-editor.org/rfc/rfc9204.html#section-4.5) · [RFC 9204 §B.1](https://www.rfc-editor.org/rfc/rfc9204.html#appendix-B.1) · [internal/qpack/encoder.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/encoder.go) · [internal/qpack/decoder.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/qpack/decoder.go)

解码器还原出一组字段后，客户端如何知道它们是信息响应、最终响应，还是正文之后的尾部？沿[同一条双向流](./messages)看一次上传中途收到的反馈。
