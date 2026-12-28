# CRYPTO 帧怎样补齐握手字节

[上一节](./tls)的 TLS 事件交给 QUIC 2150 字节。发送端已在 Handshake 级别写过 100 字节，接收端也已交给 TLS 前 100 字节。现在第一、第三段先到。第三段已经通过包认证，为什么 TLS 仍然看不见它？

TLS 按顺序解释握手字节。TLS 消息的长度字段、证书或签名都可能跨包。即使后面的内容恰好从下一条消息开始，接收端仍要先补齐之前的握手记录，才能按正确的顺序验证它们。QUIC 在每个方向、每个支持 CRYPTO 的加密级别独立保存进度。

## 按偏移拼接三段数据

下面偏移区间都含左端、不含右端。`highest` 是见过的最高结束位置，`next` 是下一个尚未交给 TLS 的字节位置。第一次面对乱序时，这两个数就会分开。

| 本次到达 | highest | next | 本次交给 TLS |
| --- | ---: | ---: | ---: |
| 开始时 | 100 | 100 | — |
| 第一段 [100,1000) | 1000 | 1000 | 900 |
| 第三段 [1900,2250) | 2250 | 1000 | 0 |
| 第二段 [1000,1900) | 2250 | 2250 | 1250 |
| 迟到的第二段副本 | 2250 | 2250 | 0 |

<CoreFigure kind="crypto" />

最后一次真正有新字节交付时，收到 900 字节却返回 1250。多出的 350 在此前就存好了。总计 `900 + 1250 = 2150`，没有漏掉或重复任何字节。

## 为什么从当前片段末尾继续找

看 `internal/transport/crypto_rx.go` 的 `cryptoRx.receive`。运行到下面这段前，代码已经检查了范围和重叠内容。`start` 保存本次处理之前的 `r.next`。写入时按 1024 字节的块切分，避免为高偏移之前的空洞分配一整块连续内存。

[internal/transport/crypto_rx.go · L138–151](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx.go#L138-L151)

~~~go
start := r.next
if end <= start {
	return nil, nil
}
for pos := max(off, start); pos < end; {
	inBlock := pos % cryptoBlockSize
	n := min(cryptoBlockSize-inBlock, end-pos)
	r.block(pos, true).store(int(inBlock), data[pos-off:pos-off+n])
	pos += n
}
r.highest = max(r.highest, end)
if off > start {
	return nil, nil
}
~~~

第三段到达时，`off=1900` 大于 `start=1000`，写完就返回空切片。第二段到达时 `off=start=1000`，这段本身连续，可以直接从 `end=1900` 往后找。`contiguous` 检查位图，碰到第一个未到位置就停止。

[internal/transport/crypto_rx.go · L152–164](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx.go#L152-L164)

~~~go
	r.next = r.contiguous(end)
	if r.next == end {
		return data[start-off:], nil
	}

	// A gap was filled. Allocate exactly once for the entire released range.
	out := make([]byte, r.next-start)
	for pos := start; pos < r.next; {
		b := r.block(pos, false)
		pos += uint64(copy(out[pos-start:], b.data[pos%cryptoBlockSize:]))
	}
	return out, nil
}
~~~

若没有额外连续字节，函数直接从输入中截取新内容。现在 `r.next=2250` 超过 `end`，必须新建一块恰好 1250 字节的输出，跨块复制。最后，只有 `len(b)>0` 才会走进 `HandleCrypto`，这一层在[握手事件分派](../source/handshake)中可以继续跟踪。

## 补洞的同时覆盖旧字节怎么办

同一偏移的重传可以和旧片段部分重叠。假如一段数据的前半段填补了缺口，末尾却与先前收到的内容冲突，先写入再报错会污染后续重组。LQUIC 在提交前先检查所有重叠位置。

[internal/transport/crypto_rx.go · L129–137](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx.go#L129-L137)

~~~go
// Validate all overlaps before committing even a single missing byte.
for pos := off; pos < min(end, r.highest); {
	inBlock := pos % cryptoBlockSize
	n := min(cryptoBlockSize-inBlock, min(end, r.highest)-pos)
	if b := r.block(pos, false); b != nil && !b.matches(int(inBlock), data[pos-off:pos-off+n]) {
		return nil, errCryptoConflict
	}
	pos += n
}
~~~

在[课程快照](../basics/why#第一次运行-lquic)根目录执行以下两个测试。

~~~sh
go test -count=1 -v -run '^(TestCryptoOverlapIsAtomic|TestCryptoReassemblySparseOffsets)$' ./internal/transport
~~~

[重叠用例](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx_test.go#L56-L82)先交付 1023 个 x，再把 abc 放在偏移 1024。此时仅缺偏移 1023。试着从偏移 1022 写入 `x!abD`，末尾 D 与旧 c 冲突。接着从相同位置写 `x?ab`，必须返回 `?abc`。若失败操作曾留下感叹号，第二次写入便不会成功。

另一个用例在接近实现上限的位置重复送来一字节，要求只分配一个页和一个块，且 `next` 仍为 0。这里的 16 MiB 结束位置上限属于快照的缓冲策略。CRYPTO 不使用应用流的 MAX_STREAM_DATA，接收端仍然需要自己的内存保护。

**核对依据**　[RFC 9000 §7.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-7.5) · [RFC 9000 §19.6](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.6) · [RFC 9001 §4](https://www.rfc-editor.org/rfc/rfc9001.html#section-4)

---

每个加密级别的 CRYPTO 偏移独立。包号也会随每次密钥切换重新计数吗？[比较四个保护级别](./levels)。
