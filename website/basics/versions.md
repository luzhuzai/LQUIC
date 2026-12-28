# QUIC v1 和 v2，如何从长头辨别版本？

[HTTP/3](./stack) 可以运行在不同的 QUIC 版本上。先做一道抓包题。两份客户端 Initial 的未保护包头分别以这些字节开头。哪份是 v2？为什么两个版本的首字节也不同？

```text
A   c3  00 00 00 01  08  83 94 c8 f0 3e 51 57 08 …
B   d3  6b 33 43 cf  08  83 94 c8 f0 3e 51 57 08 …
```

数据来自 [LQUIC 的 Initial 测试向量](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L135)。先定位字段，再解释其含义。

<BasicFigure kind="versions" />

## 先读版本，再读类型

对于这里的长头包，跳过第一个字节，接下来的四个字节就是版本字段，按网络字节序解释。A 是 v1，B 是 v2。再往后，一个 `08` 表示目标连接 ID 长 8 字节。两组示例特意使用了相同的目标 CID。

| 项目 | QUIC v1 | QUIC v2 |
| --- | --- | --- |
| 版本字段 | `0x00000001` | `0x6b3343cf` |
| 长头类型位 00 | Initial | Retry |
| 长头类型位 01 | 0-RTT | Initial |
| 长头类型位 10 | Handshake | 0-RTT |
| 长头类型位 11 | Retry | Handshake |

把 `c3` 写成二进制是 `11 00 0011`，`d3` 则是 `11 01 0011`。中间两位的不同正好对应上表。长头的头部保护会掩盖低四位，因此直接看抓包时，不能期待受保护的首字节恰好是 `c3` 或 `d3`。

短头不携带上述版本字段。解析端依靠所属连接的上下文选择规则。另一个特殊值是全零版本字段，表示版本协商包，需要单独解析。

## 为什么要有 v2？

[RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html) 让实现和网络设备真正经历一次版本变化，减少对 v1 固定编码的依赖。v2 延续了大部分 v1 的行为，同时改变了长头包类型映射、Initial 盐值、部分密钥派生标签和 Retry 完整性保护参数。

如果程序只改版本字段，仍用 v1 的盐值处理 v2 Initial，即使目标连接 ID 相同，也无法得到正确的 Initial 密钥。这解释了为什么测试要比较完整报文。v2 这个编号本身没有给出吞吐量或延迟承诺。

## 协商与验证

客户端先选择一个版本尝试通信。服务端不支持时，在满足发送条件的情况下可以返回 Version Negotiation，列出支持的版本。客户端需要检查响应和原始尝试是否匹配，再决定是否选择共同版本重试。

版本列表本身不等于经过身份认证的协商结果。[RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html) 进一步定义了版本信息的验证，以及兼容版本间的协商。不要把所有版本切换都简化为“重新握手一次”。

## 用同一对字节走一遍解析器

把开头两组向量变成抓包看到的样子。按 [RFC 9001 §5.4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4.1)，长头首字节只与掩码首字节的低四位做异或。测试里两个客户端的掩码分别以 `43` 和 `94` 开头。于是 A 变成 `c3 XOR 03 = c0`，B 变成 `d3 XOR 04 = d7`。此时还不知道包号长度，能先找到解析分支吗？

[internal/wire/header.go · L75–89](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L75-L89)

~~~go
if h.Version != Version1 && h.Version != Version2 {
	return Header{}, 0, fmt.Errorf("%w: unsupported QUIC version 0x%08x", ErrMalformed, uint32(h.Version))
}
typ := (first >> 4) & 0x03
if h.Version == Version2 { // RFC 9369 maps the type bits differently.
	switch typ {
	case 0:
		h.Type = PacketRetry
	case 1:
		h.Type = PacketInitial
	case 2:
		h.Type = PacketZeroRTT
	case 3:
		h.Type = PacketHandshake
	}
~~~

以 B 为例，`d7` 右移四位得到十六进制 `d`，再与 `03` 按位与，留下 `01`。低四位已经被移走，做这步时完全不需要还原它们。v2 的 `case 1` 得到 Initial。若误走 [v1 分支](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L90-L101)，同样的位会被当成 0-RTT，后面就会错过 Initial 特有的 Token Length 字段。

[internal/packetprotection/initial_vectors_test.go · L196–204](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L196-L204)

~~~go
reference := decode(tc.packet)
if len(packet) != len(reference) {
	t.Fatalf("packet length = %d, want %d", len(packet), len(reference))
}
for i, v := range reference {
	if packet[i] != v {
		t.Fatalf("protected byte %d = %02x, want %02x", i, packet[i], v)
	}
}
~~~

第一次比较覆盖整个受保护的包。即使只是首字节保护算错一位，也能定位到第一个不同的字节。接下来换一个方向，给解析器一份规范中已有的、正确的包。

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

`ParseHeader` 先找到包号字段的起点 `pnOffset`，核对包型、版本和整包长度。`UnprotectHeader` 再还原包号宽度和截断值。两步断言分开，失败时就能区分“找错字段位置”和“找对了位置却没能正确解除保护”。

## 实验：用两组向量交叉检查

```sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
go test -count=1 -v -run '^TestVersionNegotiationRoundTrip$' ./internal/wire
```

第一条命令应出现 RFC9001 和 RFC9369 各自的 Client、Server 四个子测试。加密结果与规范给出的固定字节比较，解密时从规范样本重新开始，避免编码器和解码器恰好犯同一个错误。

第二条命令运行[版本协商包往返测试](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/negotiation_test.go#L10)，检查连接 ID 和版本列表。它验证编码与解析的一致性，不能单独证明完整握手已通过降级保护检查。

::: details 自测 · 收到长头类型位 01 的包，可以断言是早期数据吗？
需要先看版本。v1 的 01 是 0-RTT，v2 的 01 是 Initial。未知版本也不能直接套用 v1 的类型表。
:::

**讨论题**　如果编码器和解码器都把 v2 当成 v1，哪些本地测试可能依然通过？固定向量能帮助发现什么？

[对照 v1 规范附录 A](https://www.rfc-editor.org/rfc/rfc9001.html#section-appendix.a) · [对照 v2 规范附录 A](https://www.rfc-editor.org/rfc/rfc9369.html#appendix-A)

这一次，首字节的含义依赖版本。下次换成帧类型值，末尾的字节又要怎样解释？用[一段五字节样本练习查 RFC](./rfc)。
