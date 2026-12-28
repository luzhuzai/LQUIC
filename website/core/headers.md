# 长头与短头如何定位包号和包尾

抓到一个 UDP 载荷后，先看首字节最高位。1 表示长头，0 表示短头。这只是候选格式判断，不能据此证明任意 UDP 数据是 QUIC。

## 用 v1 客户端 Initial 定位包尾

来自 [RFC 9001 附录 A.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-a.2) 的线缆前缀如下。偏移从 0 开始。

~~~text
c0 00000001 08 8394c8f03e515708 00 00 449e …
~~~

| 偏移 | 内容 | 解析后 |
| --- | --- | --- |
| 0 | c0 | 长头，低四位受保护 |
| 1–4 | 00000001 | v1 |
| 5–13 | 08 与 8 个字节 | DCID |
| 14 | 00 | SCID 长度为 0 |
| 15 | 00 | Token 长度为 0 |
| 16–17 | 449e | 两字节可变长整数，去掉长度前缀得 1182 |

为什么 449e 表示 1182？首字节的最高两位 01 告诉解析器本字段占两个字节。把 0x449e 与 0x3fff 做按位与，得到 0x049e，即 1182。Length 覆盖包号和受保护载荷。前面已有 18 字节，故这个包占据区间 [0,1200)。若此 UDP 载荷更长，可从 1200 尝试读下一个包。Retry 和版本协商没有这里的 Length 字段。遇到未知版本也不能继续套用 v1 类型表。

<CoreFigure kind="headers" />

## 短头为什么要查连接状态

短头没有显式版本、SCID、DCID 长度或包长。接收者按部署约定或连接上下文得知 DCID 长度，剩余数据直到该数据报末尾。因此一个短头包必须是数据报中的最后一个包。

注意样本的 c0 与[第一部分的 c3](../basics/versions)并不矛盾。前者已经加上头部保护。先定位包号起点，解除头部保护，才能读真实包号长度。

## 先找包尾，再找包号和密文起点

包尾已知，为什么还不知道密文从哪里开始？因为 Length 把包号也算在内，而表示包号长度的位被保护起来了。LQUIC 分两步解除这种依赖。

**第一步，先切出整个包。** `wire.ParseHeaderView` 读完长度后会同时返回 `h.PacketLen` 和 `off`。如果只传入了样例前 22 字节，虽然能完整读到 449e，下列分支仍会拒绝输入。Length 不能用来索引超过缓冲区末端的内存。

[internal/wire/header.go · L134–142](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L134-L142)

~~~go
if length > uint64(len(src)-off) {
	return Header{}, 0, ErrTruncated
}
packetLen, err := checkedInt(uint64(off) + length)
if err != nil {
	return Header{}, 0, err
}
h.PacketLen = packetLen
return h, off, nil
~~~

完整样本中这两个值分别为 1200 和 18。短头分支则返回 `len(src)` 与 `1 + shortDCIDLen`。如果已知目标 CID 是 8 字节，那么包号就从索引 9 开始。把另一个部署的 CID 长度误用到这里，后面的采样将整体错位。

**第二步，固定采样起点。** 包号最多 4 字节。无论它实际占几个字节，从包号起点再跳过 4 字节就能在受保护载荷中取样。收发双方约好这个位置，解决了“要还原长度得先采样，想采样又不知道长度”的循环依赖。

[internal/packetprotection/protection.go · L276–285](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection.go#L276-L285)

~~~go
mask, err := k.headerMask(packet[pnOffset+4 : pnOffset+20])
if err != nil {
	return 0, 0, err
}
if longHeader {
	packet[0] ^= mask[0] & 0x0f
} else {
	packet[0] ^= mask[0] & 0x1f
}
pnLen = int(packet[0]&0x03) + 1
~~~

客户端向量取 [22,38) 的 16 字节，掩码首字节是 0x43。长头只异或低四位，`0xc0 ^ 0x03 = 0xc3`，最低两位 11 再加一，得到包号宽度 4。密文恰好也从 22 开始。若包号只有两字节，密文从 20 开始，但仍从 22 采样。

## 让测试告诉你错在第几步

[internal/packetprotection/initial_vectors_test.go · L206–213](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L206-L213)

~~~go
parsed, pnOffset, err := wire.ParseHeader(reference, 0)
if err != nil || parsed.PacketLen != len(reference) || parsed.Type != wire.PacketInitial || parsed.Form != wire.LongHeader || parsed.Version != h.Version || pnOffset != offset || parsed.Length != h.Length {
	t.Fatalf("invariant header = %+v, offset %d, %v", parsed, pnOffset, err)
}
pnLen, truncated, err := keys.UnprotectHeader(reference, pnOffset, true)
if err != nil || pnLen != h.PacketNumberLen || truncated != h.PacketNumber {
	t.Fatalf("packet number = %x, width %d, %v", truncated, pnLen, err)
}
~~~

第一条断言检查包类型、版本、总长与包号起点。第二条才检查还原后的宽度与低位值。若第一条成功、第二条失败，可以缩小到密钥、采样位置与掩码处理。之后还必须通过载荷认证，才能信任并执行帧。用[解析器](../experiments/parser)点击截断样本，判断它在哪一步就应该停下来。

## 复核 v1 和 v2 的头部保护向量

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestInitialPacketVectors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L135)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
~~~

**核对依据**　[RFC 9000 §17.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.2) · [RFC 9000 §17.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.3) · [RFC 9001 §5.4](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4) · [RFC 9369 §3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3) · [internal/wire/header.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go)

---

短头里连 DCID 长度都省掉了。要靠这几个字节找到连接，两端得先约定谁签发、谁使用。[跟一次 CID 轮换](./cid)。
