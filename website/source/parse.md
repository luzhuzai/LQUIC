# 从 Initial 包头定位到 CRYPTO 明文

[UDP 分发](./udp)可以借助目标 CID 找已有连接。现在回到第一次握手，用带版本和长度字段的长头拆开解析过程。短头本身没有这里的 Length 字段。

一个常见误读是认为 ParseHeader 成功后，包号和业务内容就都可信。来检查它实际返回的信息。

[internal/wire/header.go · L8–18](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L8-L18)

~~~go
// ParseHeader parses a QUIC invariant header. shortDCIDLen is required for a
// short header because short-header destination CID length is connection state.
// The returned PacketLen identifies this packet's boundary for long headers;
// for short headers it is len(src). Header protection is not removed here.
func ParseHeader(src []byte, shortDCIDLen int) (Header, int, error) {
	h, n, err := ParseHeaderView(src, shortDCIDLen)
	if err == nil && h.Form == ShortHeader {
		h.DestConnID = append([]byte(nil), h.DestConnID...)
	}
	return h, n, err
}
~~~

## 在十六进制里手算第一个包的边界

取 [RFC 9001 附录 A.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-a.2) 的客户端 Initial。先遮住后面的密文，只看前 22 个字节。

~~~text
c0 | 00000001 | 08 | 8394c8f03e515708 | 00 | 00 | 449e | 7b9aec34
~~~

| 从 0 起的偏移 | 操作 | 下一个位置 |
| --- | --- | --- |
| 0 | 读长头首字节与四字节版本，版本为 1 | 5 |
| 5 | 读 DCID 长度 8，跳过八字节 ID | 14 |
| 14 | SCID 长度 0，令牌长度也为 0 | 16 |
| 16 | `44` 的高两位为 01，Length 共两字节，去掉前缀得 `0x049e = 1182` | 18 |

因此 `pnOff=18`，包结束位置是 `18+1182=1200`。Length 把包号也算了进去。最后列出的 `7b9aec34` 是线上受保护的字节，不能直接把它读成包号。甚至这里应该取几个字节，也要等下一步才知道。

<EngineeringFigure kind="parse" />

## 从偏移到明文

以受支持版本的普通 Initial 为例。包头解析先定位包号起点 pnOff 和包边界 h.PacketLen。连接根据级别选择密钥，检查是否有足够的头部保护采样空间。样本从 pnOff + 4 开始，常用算法需要 16 字节，因此源码出现了 pnOff + 20 的边界检查。

[internal/transport/connection.go · L740–755](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L740-L755)

~~~go
pnLen, trunc, e := keys.UnprotectHeader(p, pnOff, true)
if e != nil {
	return fmt.Errorf("%w: %v", ErrDiscardPacket, e)
}
pn, e = packetprotection.ReconstructPacketNumber(trunc, pnLen, c.spaces[space].largest)
if e != nil {
	return fmt.Errorf("%w: %v", ErrDiscardPacket, e)
}
start, end := pnOff+pnLen, h.PacketLen
if start > end {
	return ErrDiscardPacket
}
payload, err = keys.Open(pn, p[:start], p[start:end])
if err != nil {
	return c.failedOpenLocked(keys)
}
~~~

解除头部保护才知道真实 PN 长度。还原完整 PN 后，以恢复的头部为附加认证数据打开载荷。Open 失败时不能把字节交给 ParseFrameViews。成功后还会检查保留位、非空载荷及帧与级别的兼容性。短头另走 openApplicationPacketLocked，需处理密钥阶段。

## 调试时怎样验证偏移

使用下方固定向量，在 UnprotectHeader 返回后和 Open 调用前设断点，记录测试里的 `pnOffset`、`pnLen` 和 `len(aad)`，它们对应接收路径中的 `pnOff`、`pnLen` 和 `start`。v1 客户端向量的 pnOff 为 18，pnLen 为 4，因此密文从 22 开始。将结果与[报文解析器](../experiments/parser)比较，后者刻意只显示无需密钥就能读取的字段。

## 用测试把四个边界逐一钉住

上例在偏移 22 取样，解除保护后首字节为 `c3`，低两位为 3，包号占四字节，内容为 `00000002`。这次采样点恰好与密文起点相同。若包号只有两字节，采样仍从 `pnOff+4` 开始，密文却从 `pnOff+2` 开始。

[internal/packetprotection/initial_vectors_test.go · L206–217](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L206-L217)

~~~go
parsed, pnOffset, err := wire.ParseHeader(reference, 0)
if err != nil || parsed.PacketLen != len(reference) || parsed.Type != wire.PacketInitial || parsed.Form != wire.LongHeader || parsed.Version != h.Version || pnOffset != offset || parsed.Length != h.Length {
	t.Fatalf("invariant header = %+v, offset %d, %v", parsed, pnOffset, err)
}
pnLen, truncated, err := keys.UnprotectHeader(reference, pnOffset, true)
if err != nil || pnLen != h.PacketNumberLen || truncated != h.PacketNumber {
	t.Fatalf("packet number = %x, width %d, %v", truncated, pnLen, err)
}
number, err := ReconstructPacketNumber(truncated, pnLen, -1)
if err != nil || number != h.PacketNumber {
	t.Fatalf("reconstructed number = %d, %v", number, err)
}
~~~

`reference[:22]` 是已经解除头部保护的附加认证数据。用 `reference[22:]` 做密文输入在这个单包向量上成立。实际接收代码却取 `p[start:end]`，因为同一 UDP 载荷还可能跟着下一个包。

[internal/packetprotection/initial_vectors_test.go · L218–229](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L218-L229)

~~~go
aad, protected := reference[:pnOffset+pnLen], reference[pnOffset+pnLen:]
if !bytes.Equal(aad, decode(tc.header)) {
	t.Fatalf("opened header = %x", aad)
}
opened, err := keys.Open(number, aad, protected)
if err != nil || !bytes.Equal(opened, payload) {
	t.Fatalf("opened payload length = %d, %v", len(opened), err)
}
frames, err := wire.ParseFrames(opened)
if err != nil || len(frames) != 2 {
	t.Fatalf("frame count = %d, %v", len(frames), err)
}
~~~

把认证成功的明文头四字节 `06 00 40 f1` 再拆一次。CRYPTO 帧类型 6，偏移 0，长度 `0xf1=241`。这 241 字节随后才会由[握手状态机](./handshake)消费。测试还做了一个反向检查。

[internal/packetprotection/initial_vectors_test.go · L240–243](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L240-L243)

~~~go
protected[len(protected)-1] ^= 1
if _, err = keys.Open(number, aad, protected); err == nil {
	t.Fatal("modified authentication tag accepted")
}
~~~

只翻转末字节的一位，前面的长度和偏移都没变，打开载荷仍须失败。这说明定位字段、验证保护和验证对端身份是三个独立问题。Initial 的保护材料可由公开信息派生，证书身份还要交给 TLS 验证。

## 用客户端和服务端向量交叉验证 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestInitialPacketVectors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L135)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
~~~

已经能从一个合法 Initial 里取出 CRYPTO 数据了。若地址还没验证，服务端何时该接受这次尝试？[连接准入与 Retry](./connect)会再用到刚找到的两个 CID 字段。

**核对依据**　[internal/wire/header.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L22) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L716) · [internal/wire/frames.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go) · [RFC 9001 §5.4](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4)
