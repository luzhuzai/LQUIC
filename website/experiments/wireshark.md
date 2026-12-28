# Wireshark 抓包实验，找到 Initial 的保护样本

上一节可以直接看到每条流接收了哪些字节。网络接口上看到的却是受保护的包。本次只做一个能逐字节核对的任务，从两条捕获记录中找到取样位置。

先<a :href="withBase('/initial-vectors.pcap')" download>下载 Initial 样本包</a>。这是用 RFC 9001 和 9369 附录 A.2 的客户端字节构造的离线 PCAP。以太网头、IPv4 地址、UDP 端口与时间戳为合成值。两条记录各有 1200 字节 UDP 载荷，属于两个独立示例，不是一段真实会话。

<ObservationLab mode="wire" />

## 在 Wireshark 中复核

1. 用 File → Open 打开文件，显示过滤器填 `udp.port == 443`，应看到两条记录。若没有识别 QUIC，在 Analyze → Decode As 中检查 UDP 端口的解码协议。
2. 展开 UDP，Length 应为 1208，包含 8 字节 UDP 头。展开 QUIC 读取版本。两条记录的目标 CID 都是 `8394c8f03e515708`。
3. 试用 `quic.version == 0x6b3343cf` 查找第二条。若版本过旧或无法识别，直接在原始 UDP 载荷读 `d7 6b 33 43 cf`。v2 的类型位 01 表示 Initial，不能沿用 v1 映射。
4. 对照[浏览器解析器](./parser)的长度与偏移。观察 Initial 可用公开信息派生保护材料的特点。仅凭此样本无法推导后续 1-RTT 会话密钥。

## 把 Wireshark 的三个长度对回代码

在第一条合成记录中切换到字节视图。这个文件的以太网头为 14 字节，IPv4 头为 20 字节，UDP 头为 8 字节。QUIC 首字节在帧内偏移 42，所以 QUIC 相对偏移 18 的包号字段位于帧内偏移 60。头部保护样本从帧内偏移 64 取 16 字节。这个加法只适用于本文件的封装，换成回环捕获先重新确认链路层。

| 观察点 | 数值 | 计算依据 |
| --- | --- | --- |
| UDP Length | 1208 | UDP 头 8 加载荷 1200 |
| QUIC Length | 1182 | 从包号起点到本包结尾 |
| Go 中的样本 | 16 字节 | 相对 UDP 载荷取 `[22,38)` |

[internal/packetprotection/initial_vectors_test.go · L184–195](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L184-L195)

~~~go
packet := append(bytes.Clone(header), ciphertext...)
sample := packet[offset+4 : offset+20]
if !bytes.Equal(sample, decode(tc.sample)) {
	t.Fatalf("sample = %x", sample)
}
mask, err := keys.headerMask(sample)
if err != nil || !bytes.Equal(mask[:], decode(tc.mask)) {
	t.Fatalf("mask = %x, %v", mask, err)
}
if err = keys.ProtectHeader(packet, offset, true); err != nil {
	t.Fatal(err)
}
~~~

代码用 `offset+4` 取样，向后到 `offset+20` 为止。第一条记录的样本应为 `d1b1c98dd7689fb8ec11d242b123dc9b`。如果前四字节读到 `7b9aec34`，说明停在包号起点，少加了 4。拿原始字节视图核对，别把解码器恢复出来的包号重新写回线上数据。

## 只抓自己的回环实验

在本机选择回环接口，macOS 常为 lo0，Linux 常为 lo。可在抓取前使用捕获过滤器 `udp and host 127.0.0.1`，运行下方本地测试后立即停止。测试使用动态端口，不能预先限定为 443。按实际 UDP 会话筛选，必要时手动指定 QUIC 解码。回环中可能有其他程序的数据，避免公开原始抓包。

捕获过滤器与显示过滤器语法不同。参见 [Wireshark 捕获过滤器](https://www.wireshark.org/docs/wsug_html_chunked/ChCapCaptureFilterSection.html)和 [QUIC 显示字段](https://www.wireshark.org/docs/dfref/q/quic.html)。

~~~sh
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
~~~

下面的固定向量测试用于对照文件内容，不产生上述两份样本的真实网络流量。

## 用 RFC 向量核对两种版本 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestInitialPacketVectors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L135)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
~~~

**核对依据**　[RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2) · [RFC 9369 §3](https://www.rfc-editor.org/rfc/rfc9369.html#section-3) · [internal/packetprotection/initial_vectors_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go)

抓包工具看到的记录数与应用发起系统调用的次数也可能不同。进入性能篇，从 [UDP GSO 分段与 GRO 接收](../performance/offloads)看两者怎样对应。

<script setup>
import { withBase } from "vitepress"
</script>
