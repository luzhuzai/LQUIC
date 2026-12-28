# QUIC 变长整数的宽度与取值

在[拆解 STREAM 帧](./packets)时，`03` 表示三个字节的载荷。现在将它换成 `40 03`，后面依旧是 abc。应用会多收到一个字节吗？

不会。多出的字节用于描述长度，这个长度本身仍然是 3。要验证这句话，需要分别回答两个问题。**这个整数占几字节？去掉描述宽度的位以后，它的值是多少？**

## 先看最高两位

QUIC 的变长整数用第一个字节的最高两位表示总宽度。把它们当成一个 0 到 3 的指数 k，整个字段占 2ᵏ 个字节。余下部分按网络字节序读，高位在前。宽度中已经包含首字节。

| 前两位 | 字节数 | 表示数值的位数 | 这个宽度能表示的最大值 |
| --- | ---: | ---: | ---: |
| 00 | 1 | 6 | 63 |
| 01 | 2 | 14 | 16,383 |
| 10 | 4 | 30 | 1,073,741,823 |
| 11 | 8 | 62 | 2⁶²−1 |

所以 `3f` 可以单独表示 63，64 的最短表示却是 `40 40`。只给解析器一个 `40`，它读到的前缀是 01，会继续要第二字节。若输入到此结束，结果是截断错误。

## 从 44 9e 读出 1182

这两个字节来自 [RFC 9001 附录 A.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-a.2) 的 v1 客户端 Initial。先只看这个字段，暂时不必知道它在包里的位置。

1. `44` 写成二进制是 `01000100`。高两位 01 表示要读两字节。
2. 用 `0x3f` 清掉高两位，剩下 `000100`，也就是 4。
3. 读取 `9e`，它等于 158。第一部分放到高八位，得到 `4 × 256 + 158 = 1182`。

<CoreFigure kind="varint" />

下面的 `ParseVarInt` 同时返回数值 `v` 和读取宽度 `n`。读完一个字段时，游标要向前移动 `n`，绝不能直接加 `v`。只有上层确定这个字段表示后续载荷长度时，才会再检查能不能继续取 1182 字节。

[internal/wire/varint.go · L61–74](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/varint.go#L61-L74)

~~~go
func ParseVarInt(src []byte) (uint64, int, error) {
	if len(src) == 0 {
		return 0, 0, ErrTruncated
	}
	n := 1 << (src[0] >> 6)
	if len(src) < n {
		return 0, 0, ErrTruncated
	}
	v := uint64(src[0] & 0x3f)
	for _, b := range src[1:n] {
		v = (v << 8) | uint64(b)
	}
	return v, n, nil
}
~~~

为什么在位运算之前检查 `len(src)`？零长度切片连第一个字节都没有。读出宽度后还有第二关，只有剩余输入足够，才可以取 `src[1:n]`。这两关失败都返回宽度 0，便于调用者在字段起点报告错误。

## 同一个整数能否有两种合法写法

回到开头的 `40 03`。清掉 `40` 的宽度前缀得到零，再拼上 03，值就是 3。一般的 QUIC 变长整数不要求最短编码，除非具体字段有额外约束。LQUIC 的 `AppendVarInt` 写出时会先用 `VarIntLen` 寻找最短宽度。于是同一个合法字段解码再编码后，字节序列可能变短。

[internal/wire/varint.go · L17–30](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/varint.go#L17-L30)

~~~go
func VarIntLen(v uint64) int {
	switch {
	case v < 1<<6:
		return 1
	case v < 1<<14:
		return 2
	case v < 1<<30:
		return 4
	case v <= MaxVarInt:
		return 8
	default:
		return 0
	}
}
~~~

**一个重要例外是帧类型。** PING 的类型值为 1。`01` 与 `40 01` 都能被整数函数读成 1，但把后者放在帧类型位置，帧解析器会拒绝它。看 `parseFrames` 怎样把数值规则和字段规则分开。

[internal/wire/frames.go · L553–563](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go#L553-L563)

~~~go
func parseFrames(src []byte, frames []Frame, borrow bool) ([]Frame, error) {
	for off := 0; off < len(src); {
		start := off
		typ, typeLen, typeErr := ParseVarInt(src[off:])
		if typeErr != nil {
			return nil, fmt.Errorf("frame at offset %d: %w", start, typeErr)
		}
		if typeLen != VarIntLen(typ) {
			return nil, fmt.Errorf("%w: non-minimal frame type %#x", ErrMalformed, typ)
		}
		off += typeLen
~~~

`typeLen` 表示输入实际用了几个字节，`VarIntLen(typ)` 表示足够表达该值的最少字节数。两者不同，就命中 `ErrMalformed`。因此不能把整数解析成功直接当成整帧有效。

## 用三组种子检验读写边界

在[课程快照](../basics/why#第一次运行-lquic)根目录运行下面的种子用例。这里只执行预设输入，不启动持续模糊测试。

~~~sh
go test -count=1 -v -run '^FuzzVarInt$' ./internal/wire
~~~

[测试输入与断言](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/fuzz_test.go#L10-L35)里有 `25`、`40 25` 和 `80 00`。前两组都得到数值 37，读取宽度分别是 1 与 2，重新编码都只需 1 字节。第三组宣称需要 4 字节却只给了 2，必须报告截断。这个用例只测整数，帧类型的额外限制要看上面的调用方。

**核对依据**　[RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000.html#section-16) · [RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4) · [RFC 9000 附录 A.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-a.1)

---

有了 1182，还要知道从哪里开始计数，才能在 UDP 载荷中准确切出一个包。[用长头定位包尾](./headers)。
