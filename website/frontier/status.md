# QUIC 扩展进展与 MOQT 版本审查

**资料核对日期为 2026 年 12 月 17 日。** 本页只跟踪课程涉及的扩展。左侧链接指向可继续更新的标准入口，右侧说明固定快照 f22c3da 的实现依据。草案会演进，阅读时请核对版本后缀。

| 主题 | 核对时公开文档 | 快照证据 |
| --- | --- | --- |
| [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221.html) | RFC 9221 | [帧向量与 HTTP 映射](./datagram) |
| [QUIC-LB](https://datatracker.ietf.org/doc/draft-ietf-quic-load-balancers/) | draft-22 | [编码与轮换演示](./lb) |
| [Multipath QUIC](https://www.rfc-editor.org/rfc/rfc10069.html) | 2026 年 11 月发布 RFC 10069 | [快照标注 draft-21](./multipath) |
| [可靠流重置](https://datatracker.ietf.org/doc/draft-ietf-quic-reliable-stream-reset/) | draft-11 | [RESET_STREAM_AT 与可靠前缀](./reset) |
| [WebTransport over HTTP/3](https://datatracker.ietf.org/doc/draft-ietf-webtrans-http3/) | draft-17 | [快照标注 draft-16/17](./webtransport) |
| [MOQT](https://datatracker.ietf.org/doc/draft-ietf-moq-transport/) | draft-23 | [快照按 draft-22 协商](./moq) |

## 用同一个 GOAWAY 比较两个版本

如果目标实现只接受 `moqt-23`，把[中继例子](./moq)里的 `moqt-22` 替换掉能否对接？先从 [draft-23 附录 A.1](https://www.ietf.org/archive/id/draft-ietf-moq-transport-23.html#appendix-A.1) 找到变化，再选一条在两个版本中都存在的消息，逐字节推演。

假设发送 MOQT 控制流上的 GOAWAY，不指定新 URI，等待时间为 10 ms。这里讨论的是应用层会话迁移，和 HTTP/3 在连接上发送的 GOAWAY 属于不同协议。两版消息类型都是 `0x10`，消息体都是 `00 0a`。差异出在长度字段。

| 版本 | 类型 | 消息体长度 | URI 长度 | Timeout |
| --- | --- | --- | --- | --- |
| [draft-22 §9.2](https://www.ietf.org/archive/id/draft-ietf-moq-transport-22.html#section-9.2) | `10` | `00 02` | `00` | `0a` |
| [draft-23 §9.2](https://www.ietf.org/archive/id/draft-ietf-moq-transport-23.html#section-9.2) | `10` | `02` | `00` | `0a` |

draft-22 固定用两字节大端整数表达长度。draft-23 采用 MOQT 的 `vi64`，这里值 2 只需一字节。`vi64` 依靠前导 1 的数量确定宽度，和 QUIC 传输层用高两位选择 1、2、4、8 字节的规则不同。

<AppFigure kind="status" />

## Message.MarshalBinary 如何写入长度

[moqt/messages.go · L206–213](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/messages.go#L206-L213)

~~~go
case MsgGoAway:
	if len(f.NewSessionURI) > 8192 {
		return nil, ErrProtocol
	}
	b, err = appendLengthPrefixed(b, []byte(f.NewSessionURI))
	if err == nil {
		b, err = appendVarint(b, f.Timeout)
	}
~~~

先写有长度前缀的 URI，再写等待时间。URI 为空仍要占一个长度字节，所以消息体长为 2。下面这段代码才负责外层封装。

[moqt/control.go · L37–51](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/control.go#L37-L51)

~~~go
func (m Message) MarshalBinary() ([]byte, error) {
	if !knownMessageType(m.Type) {
		return nil, fmt.Errorf("%w: unknown message type %#x", ErrProtocol, uint64(m.Type))
	}
	if len(m.Body) > int(^uint16(0)) {
		return nil, fmt.Errorf("%w: control body exceeds 65535 bytes", ErrMalformed)
	}
	b, err := appendVarint(nil, uint64(m.Type))
	if err != nil {
		return nil, err
	}
	b = appendUint16(b, uint16(len(m.Body)))
	b = append(b, m.Body...)
	return b, nil
}
~~~

类型经 `appendVarint` 写入，而长度调用 `appendUint16`。消息体超过 65535 字节会在编码前被拒绝。draft-23 另引入 [MAX_CONTROL_MESSAGE_SIZE](https://www.ietf.org/archive/id/draft-ietf-moq-transport-23.html#section-9.1.8)，最小值和默认值都是 65535。收到对端 SETUP 前也要使用默认值。即使长度字段能表示更大的数，发送方也不能直接假设对端接受。

## 让新版字节走进旧解码器

[moqt/control.go · L53–67](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/control.go#L53-L67)

~~~go
func ParseMessage(src []byte) (Message, int, error) {
	off := 0
	t, err := readVarint(src, &off)
	if err != nil {
		return Message{}, 0, err
	}
	b, err := readFixed(src, &off, 2)
	if err != nil {
		return Message{}, 0, err
	}
	n := int(uint16(b[0])<<8 | uint16(b[1]))
	body, err := readFixed(src, &off, n)
	if err != nil {
		return Message{}, 0, err
	}
~~~

把 `10 02 00 0a` 交给当前 `ParseMessage`。读完类型后它取出两个字节 `02 00`，合成十进制 512。此时输入只剩 `0a`，第二次 `readFixed` 不可能成功。反方向用新版规则读旧字节，读到第一个 `00` 就会得到长度零，连 URI 长度都无法从消息体读出。子协议字符串一致无法纠正这种边界错位。

## 修好长度后还要看状态机

[draft-23 附录 A.1](https://www.ietf.org/archive/id/draft-ietf-moq-transport-23.html#appendix-A.1) 还把 FILL_PARAMETERS 从字节长度改成参数个数，并将 FETCH_OK 改成 REQUEST_OK，移除了 End Location 和 End Of Track。检查快照的 FETCH 响应分支。

[moqt/messages.go · L395–408](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/messages.go#L395-L408)

~~~go
case MsgFetchOK:
	var v []byte
	v, err = readFixed(src, &off, 1)
	if err == nil && v[0] > 1 {
		err = ErrProtocol
	}
	if err == nil {
		f.EndOfTrack = v[0] == 1
	}
	if err == nil {
		f.EndLocation, err = readLocation(src, &off)
	}
	if err == nil {
		err = readParams(true)
~~~

旧代码先读布尔标志并校验只能为 0 或 1，再读位置和参数。若只替换长度编码，这个分支和依赖这些字段的断言仍然需要调整。

[moqt/native_test.go · L152–161](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/native_test.go#L152-L161)

~~~go
results := make(chan error, 8)
for i := 0; i < 8; i++ {
	go func() {
		desc := i%2 == 1
		response, got, e := sub.Fetch(ctx, name, Location{}, &Location{Group: 10}, desc)
		if e == nil && (response.EndLocation != (Location{Group: 2, Object: 3}) || len(got) != 3 || got[0].Datagram != desc || got[2].Datagram == desc) {
			e = ErrMalformed
		}
		results <- e
	}()
~~~

测试每次都要求 `response.EndLocation` 等于组 2 对象 3。这条断言本身就体现出旧版语义。可以在快照中重跑它，观察旧版本的回归基线。

~~~sh
go test -count=1 -v -run '^TestNativeWebTransportRelay$' ./moqt
~~~

## 怎样表述实现进度

阅读实现时给结论带上版本和验证范围。代码分支能说明当前解析器期待哪些字段。本地回环能检查两端在这些路径上是否一致。与独立实现互通还需要记录对端版本和场景，并覆盖错误输入、未协商能力和状态转换。以 Multipath 为例，公开标准已经发布，但没有最终文本的差异审查和对端验证时，不能仅凭旧版测试推断完整符合最终 RFC。

**核对依据**　[RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html) · [moq-transport-23](https://www.ietf.org/archive/id/draft-ietf-moq-transport-23.html) · [moq-transport-22](https://www.ietf.org/archive/id/draft-ietf-moq-transport-22.html) · [README.zh-CN.md](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/README.zh-CN.md) · [moqt/doc.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/doc.go)

回到[中继测试](./moq)，试着把每一条断言标记为“字节布局”“本会话约束”或“跨会话结果”。这能帮你判断一次草案更新究竟需要重跑哪些验证。
