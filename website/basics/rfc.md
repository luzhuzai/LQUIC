# 如何读 QUIC RFC？用五个字节追踪帧边界

从一个能验证的问题开始。假设你在解析扩展帧，看到以下五个十六进制字节。最后的 `01` 是 PING 帧，还是消息内容？

```text
31 02 61 62 01
```

把它当作一个包解密后完整的帧序列。先选 31 播放，再切换到 30 重看，留意最右边的 01 何时换了含义。

<BasicFigure kind="datagram" />

## 第一步，确定问题属于哪份规范

RFC 是编号发布的文档，可能是标准轨道、实验性或信息性文件。读之前先看文档状态、是否已被替代、更新关系和勘误。Internet-Draft 仍可能变化，引用时要记录具体草案版本。

| 想解决的问题 | 阅读入口 |
| --- | --- |
| 流、连接、包和帧怎样定义？ | [RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html) |
| TLS 怎样提供密钥、保护包？ | [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html) |
| 何时判丢、如何处理拥塞？ | [RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html) |
| HTTP 请求如何映射到 QUIC？ | [RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html) |
| HTTP 头部如何压缩？ | [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html) |
| 如何发送不可靠数据报？ | [RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html) |
| v2 修改了哪些编码？ | [RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html) |

这次先读 [RFC 9221 §4](https://www.rfc-editor.org/rfc/rfc9221.html#section-4)。它定义 DATAGRAM 帧。遇到可变长整数，再回到 [RFC 9000 §16](https://www.rfc-editor.org/rfc/rfc9000.html#section-16)。这样只需要在两处文档之间跳转。

## 第二步，把字段图还原成字节

DATAGRAM 的两种类型分别是 `0x30` 和 `0x31`。最低位表示是否带显式长度。QUIC 可变长整数的前两位决定编码占用的字节数。例子里的类型和长度都以二进制 `00` 开头，各占一个字节。

| 位置 | 字节 | 读法 |
| --- | --- | --- |
| 0 | `31` | DATAGRAM，带长度 |
| 1 | `02` | 后面的消息占 2 字节 |
| 2–3 | `61 62` | ASCII 字符 a、b |
| 4 | `01` | 下一帧，类型为 [PING](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.2) |

如果只把第一个字节换成 `30`，后面的 `02 61 62 01` 全是 DATAGRAM 的内容。没有显式长度时，负载延伸到当前 **QUIC 包** 的末尾。此时最后的 `01` 已经失去独立帧的含义。

### 在解析器里追踪下一个字节

调用 `parseDatagram` 时，外层已读完类型，所以本例 `off = 1`。返回的第二个值告诉外层应从哪里读下一帧。

[internal/wire/frames.go · L765–781](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go#L765-L781)

~~~go
func parseDatagram(src []byte, off int, typ uint64) (Frame, int, error) {
	if typ == 0x30 {
		return DatagramFrame{Data: append([]byte(nil), src[off:]...), Length: false}, len(src), nil
	}
	n, err := parseVar(src, &off)
	if err != nil {
		return nil, off, err
	}
	length, err := checkedInt(n)
	if err != nil {
		return nil, off, err
	}
	if length > len(src)-off {
		return nil, off, ErrTruncated
	}
	return DatagramFrame{Data: append([]byte(nil), src[off:off+length]...), Length: true}, off + length, nil
}
~~~

按 `31 02 61 62 01` 代入。读长度使 `off` 从 1 变成 2，`length = 2`。此时还有 3 字节，能取出 `src[2:4]` 并返回 4，于是外层还有机会解析下标 4 的 PING。若改成 `30`，第一个分支直接返回 5，外层循环就结束了。

再把输入缩短成 `31 02 61`。长度值本身合法，但 `len(src) − off = 1`，声明的 2 字节放不下。先做这一检查，才能确保后面的 Go 切片操作在输入范围内。

## 第三步，分清规范强度和适用范围

先检查文档是否引入 [BCP 14 的关键词约定](https://www.rfc-editor.org/rfc/rfc8174.html)。适用这一约定时，大写的 MUST 表示必须满足，MUST NOT 表示禁止，SHOULD 表示有充分理由并理解后果时才偏离，MAY 表示可选。

例如，[RFC 9221 §3](https://www.rfc-editor.org/rfc/rfc9221.html#section-3) 还约束何时能发送 DATAGRAM。正常握手后，端点需要先获知对端给出的非零 `max_datagram_frame_size`，并遵守该上限。这里计算整个帧的长度，包含类型和可能的长度字段。早期数据还要另外查恢复时的规则。

这就分开了两个问题：一段字节能否解析，以及当前连接能否发送这段字节。只通过编解码测试无法回答第二个问题。

### 用同一条消息检查发送条件

[internal/transport/connection.go · L1856–1865](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1856-L1865)

~~~go
func (c *Connection) sendDatagramLocked(data []byte) error {
	if c.state != StateEstablished || !c.hasPeerTP {
		return errors.New("transport: DATAGRAM requires an established connection")
	}
	if c.peerTP.MaxDatagramFrameSize == 0 || c.cfg.TransportParameters.MaxDatagramFrameSize == 0 {
		return errors.New("transport: DATAGRAM was not negotiated")
	}
	if len(c.pending) >= 256 {
		return streams.ErrWouldBlock
	}
~~~

本快照的这条发送路径选择只在连接建立且两端都声明支持时接收消息。排队项达到 256 也会暂时拒绝新消息。若换另一份实现，这些本地限制可以不同。要确认究竟比较的是哪一种长度，还得继续往下读。

[internal/transport/connection.go · L1869–1875](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1869-L1875)

~~~go
size := 1 + wire.VarIntLen(uint64(len(data))) + len(data)
if uint64(size) > c.peerTP.MaxDatagramFrameSize || size+128 > c.cfg.MaxDatagramSize {
	return errors.New("transport: DATAGRAM exceeds peer or path size limit")
}
frame := wire.DatagramFrame{Data: append([]byte(nil), data...), Length: true}
c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: frame})
return c.flushLocked()
~~~

把 `ab` 交给这条 API，编码方式固定带长度，帧大小为 `1 + 1 + 2 = 4`。对端上限若为 3，就算正文只有 2 字节也发不出去。若为 4，仍要过本地路径大小检查。代码预留的 128 字节和前面的 256 项队列上限都是本快照的工程取值。开头示例里的最后一个 PING 属于下一帧，不占 DATAGRAM 帧的这 4 字节。

## 第四步，写下能证伪的预期

打开 [extension_frames_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/extension_frames_test.go#L9)，先遮住断言，自己判断三组输入。

| 输入 | 预期 |
| --- | --- |
| `31 01 61 01` | 一条消息 a，随后是 PING |
| `30 02 61 62 01` | 一条 4 字节消息 |
| `31 02 61` | 声明长度为 2，却只剩 1 字节，解析失败 |

```sh
go test -count=1 -v -run '^TestRFC9221DatagramWireVectors$' ./internal/wire
```

实际测试还会重新编码并对比原始字节。第三组截断输入的错误名 `ErrTruncated` 是 LQUIC 的实现选择。判断协议是否合规时，应继续检查接收端如何处理这个错误。

::: details 自测 · 如何编码一条空 DATAGRAM，再紧接一个 PING？
使用 `31 00 01`。显式长度 0 使 DATAGRAM 在长度字段后结束。若写成 `30 01`，接收方会把 01 当成消息内容。
:::

## 第一部分结课练习

任选一个问题，把“我的判断、规范章节、源码位置、实验结果、还没验证的条件”写成一条学习笔记。

- 为什么确认包 5 还不足以靠包阈值判定包 3 丢失？
- 为什么看见 1-RTT 短头不能独立判断 QUIC 版本？
- 为什么 HTTP/3 一条请求流的字节到齐了，头部仍可能无法解码？

到[动手实验](../labs)复查命令，或去[学习社区](../community)分享你的推理。标记学完后，[首页](/)会显示当前浏览器中的学习进度。

现在已经能用长度决定一帧的末尾。第二部分换成 STREAM 和 PADDING。带着同样的问题，继续找 [Packet 与 Frame 的边界](../core/packets)。
