# QUIC DATAGRAM 与 HTTP 请求关联

协作文档的光标在 40 毫秒内移动了三次，坐标编号依次为 7、8、9。若 8 丢了，等它重传会延迟更新。若 9 已显示，迟到的 8 反而会让光标倒退。可以把修改文档的操作放在可靠流里，把坐标放在保留消息边界的 DATAGRAM 里，再由应用在消息中携带序号，主动忽略旧值。

## 一个 ACK 能说明什么

DATAGRAM 帧会引发 ACK，也消耗拥塞窗口。包被判丢后 QUIC 不会自动重发其中的 DATAGRAM 数据。如果同一个包还带有可靠流数据，丢失的流区间仍可在后续包中补发。两种内容的恢复策略在同一个包里也能不同。

接收端可以在本地队列已满时丢弃消息，发送端收到 ACK 只能说明包已被对方传输层收到。DATAGRAM 不消耗 STREAM 的 MAX_DATA 额度，应用还得自己限制产生速率。对坐标这种只关心最新值的场景，可以在排队前用新值替换尚未发送的旧值。

## 把一条 HTTP 消息装进 100 字节

对端的 `max_datagram_frame_size` 约束整个 QUIC DATAGRAM 帧。设它为 100，帧类型 `0x31` 显式写长度。裸载荷 97 字节时，`1 + 2 + 97 = 100`，再多一字节就超限。如果多个扩展 CONNECT 请求共享连接，还需要在载荷里说明这条消息属于哪个请求。

客户端双向流 ID 的低两位固定为零，RFC 9297 用 Quarter Stream ID 省掉这两位。请求流 12 对应 3，最短编码为 `03`。于是应用只剩 96 字节。代入[变长整数练习](../basics/rfc)再核算一次。

~~~text
31    40 61    03    [96 字节应用数据]
类型   长度97   12/4
~~~

若换成流 256，值 64 需要 `40 40` 两字节，应用上限降到 95。这里还假定外层 QUIC 包能装进路径允许的大小。RFC 9297 也定义了通过可靠流发送的 DATAGRAM Capsule，它会继承流的可靠、有序语义，不能直接套用上述丢失行为。

<AppFigure kind="datagram" />

## 沿发送路径检查两层预算

LQUIC 的 `WithDatagrams` 接入扩展 CONNECT。除了 QUIC 传输参数，还要有 HTTP/3 的 H3_DATAGRAM 设置和应用协议支持。关联建立后，先把应用数据加上请求前缀。

[http3/datagram.go · L78–84](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/datagram.go#L78-L84)

~~~go
func sendHTTPDatagram(st *transport.Stream, payload []byte) error {
	if len(payload) > 65527 {
		return errors.New("http3: datagram exceeds maximum UDP payload")
	}
	b, _ := appendHTTP3Varint(nil, st.ID()/4)
	return st.SendDatagram(append(b, payload...))
}
~~~

这里的 65527 只是提前排除明显过大的输入。`st.SendDatagram` 检查流仍可写后，把带前缀的数据交给连接。找出下面哪个 `len(data)` 等于 97。

[internal/transport/connection.go · L1856–1875](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1856-L1875)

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
	if len(data) > c.cfg.MaxDatagramSize {
		return errors.New("transport: DATAGRAM exceeds peer or path size limit")
	}
	size := 1 + wire.VarIntLen(uint64(len(data))) + len(data)
	if uint64(size) > c.peerTP.MaxDatagramFrameSize || size+128 > c.cfg.MaxDatagramSize {
		return errors.New("transport: DATAGRAM exceeds peer or path size limit")
	}
	frame := wire.DatagramFrame{Data: append([]byte(nil), data...), Length: true}
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: frame})
	return c.flushLocked()
~~~

所有 `len(data)` 都已包含 `03`。真正的帧长由 `size` 计算，`Length: true` 对应带长度的形式。这个实现另为外层开销预留 128 字节，待发送队列长度达到 256 时返回 `ErrWouldBlock`。这两个数字是快照中的本地选择。函数会复制消息后入队，返回成功也不能作为对方应用已读取的凭据。

## 在接收端把消息送回正确请求

[http3/datagram.go · L199–213](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/datagram.go#L199-L213)

~~~go
quarter, n, err := decodeVarintBytes(b)
if err != nil || quarter >= 1<<60 {
	p.fail(errDatagram, errors.New("http3: invalid quarter stream ID"))
	return
}
if quarter >= p.conn.ClientStreamLimit() {
	p.fail(errID, errors.New("http3: datagram exceeds stream limit"))
	return
}
p.datagrams.mu.Lock()
route, ok := p.datagrams.active[4*quarter]
p.datagrams.mu.Unlock()
if !ok {
	continue
}
~~~

解析器先限制编号范围，再检查流上限。用 `4*quarter` 找到活动请求，例子中就是 12。没有相应记录则跳过这条消息，不能把它交给碰巧也在等待读取的其他请求。

[http3/datagram_test.go · L92–104](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/datagram_test.go#L92-L104)

~~~go
	if err := streams[1].Send([]byte("test")); err != nil {
		t.Fatal(err)
	}
	if err := streams[0].Send(nil); err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"/a", "/btest"} {
		got, err := streams[i].Receive(ctx)
		if err != nil || string(got) != want {
			t.Fatalf("datagram %d = %q, %v", i, got, err)
		}
	}
}
~~~

测试先创建 `/a` 和 `/b` 两条扩展 CONNECT，服务端会把请求路径拼到数据前回送。客户端先向 `/b` 发 `test`，再向 `/a` 发空消息，却按相反顺序读取。预期分别是 `/a` 和 `/btest`。这同时验证了按请求分派和空应用载荷，发送顺序本身不构成网络交付顺序的保证。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestHTTPDatagramsWithoutWebTransport`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/datagram_test.go#L42)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestHTTPDatagramsWithoutWebTransport$' ./http3
~~~

**核对依据**　[RFC 9221 §3](https://www.rfc-editor.org/rfc/rfc9221.html#section-3) · [RFC 9221 §4](https://www.rfc-editor.org/rfc/rfc9221.html#section-4) · [RFC 9221 §5](https://www.rfc-editor.org/rfc/rfc9221.html#section-5) · [RFC 9297 §2](https://www.rfc-editor.org/rfc/rfc9297.html#section-2) · [internal/wire/extension_frames_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/extension_frames_test.go)

光标可以整条丢弃，但会话编号若跟在丢失的流前缀里，接收方就不知道该把资源记到谁头上。下一课尝试[只保住开头四个字节](./reset)。
