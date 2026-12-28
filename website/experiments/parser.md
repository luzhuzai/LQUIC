# QUIC 报文解析器，定位首包边界

在[握手动画](./handshake)的第一趟里，客户端发出了 Initial。现在把协议名换成程序能读取的字节，从同一个包的开头量到结尾。

输入从 QUIC 首字节开始的完整 UDP 载荷。每个字节写成两个十六进制数字，可以有空白。不要包含以太网、IP、UDP 头、行偏移或 0x 前缀。内容在浏览器本地计算。

<Lab mode="parser" />

## 三次检查

1. 选择 v1 样本。首字节 c0，版本 00000001，DCID 长度为 8，包号起点 18，首包总长 1200。偏移从 0 开始，界面显示的起止位置包含两端。
2. 换成 v2 样本。首字节变为 d7，长头类型位变了，类型仍是 Initial。两个样本分别来自 RFC 9001、9369 附录 A.2，字节取自[快照中的固定向量](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go)。
3. 选择截断样本。长度字段能读出，但后续字节不足。若把两个完整样本直接拼接，界面应提示余下 1200 字节。拼接仅用于检查边界，并不表示这样的版本组合适合真实连接。

## 解析能力的边界

支持 v1/v2 长头、版本协商结构和给定 DCID 长度的短头候选。只解析首包，不解除头部保护，不验证认证标签，不判断连接状态或解析加密帧。结构可读不意味着报文有效。未知版本在读取版本号后停止。若想核对真实解密流程，转到[源码解析](../source/parse)。

## 把报错消息还原成源码条件

在 v1 样本末尾删去一个完整字节。包头、DCID、Token 和 Length 都仍可读，但输入只剩 1199 字节。长度字段的值是 1182，读完长度字段时游标在 18，实际剩余 `1199−18=1181`，短了一个字节。先预测应该在哪一层失败，再对照下面的判断。

[internal/wire/header.go · L126–142](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go#L126-L142)

~~~go
length, err := parseVar(src, &off)
if err != nil {
	return Header{}, 0, err
}
h.Length = length
if length == 0 {
	return Header{}, 0, fmt.Errorf("%w: protected long-header packet has no packet number", ErrMalformed)
}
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

第一次检查拒绝长度 0，本例会通过。第二次把声明长度与剩余输入直接比较，命中 `ErrTruncated`。只有这两关都通过，才计算首包结束位置并返回 `off`。把删掉的字节补回，再添一个字节，结束位置依旧是 1200，界面会留下 1 个未解析字节。这并不能证明尾巴是一个有效的第二包。

再试一次等长修改。只改最后一个十六进制数字，结构解析结果应保持不变。[实际解密测试](../source/parse)也做了等长修改，并要求认证失败。如果两个工具给出不同结果，先比较它们各自验证到了哪一层。

## 用标准向量验证包头和载荷 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestInitialPacketVectors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L135)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
~~~

**核对依据**　[RFC 9000 §17](https://www.rfc-editor.org/rfc/rfc9000.html#section-17) · [RFC 9001 §5.4](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.4) · [RFC 9369 §3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3) · [internal/wire/header.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/header.go)

边界清楚后，完整接收路径还要解除保护并验证载荷。成功接收多包之后，该[怎样把包号集合写进 ACK](./ack)？
