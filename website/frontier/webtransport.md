# WebTransport 的会话路由与流控

同一个站点打开两个白板房间 A 和 B，共享一条 HTTP/3 连接。房间内，笔画历史需要可靠传送，实时光标更在意新鲜度。怎样让新开的流落到正确的房间，又避免一个房间用尽另一个房间的会话额度？

## 一个会话从哪条流开始

底层 QUIC 连接负责加密、拥塞控制和流传输。每个房间各用一次扩展 CONNECT 建立 WebTransport 会话，之后可以有很多条独立数据流以及[数据报](./datagram)。CONNECT 请求流在会话期间保持打开。停止一条数据流、关闭一个会话和结束底层连接的影响范围逐级扩大。

快照的 `DialWebTransport` 使用 `:protocol = webtransport-h3`。先检查能力，再检查每次请求是否可以建立会话。

[http3/webtransport.go · L67–72](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/webtransport.go#L67-L72)

~~~go
func (p *peerControlState) supportsWebTransport() bool {
	tp, ok := p.conn.PeerTransportParameters()
	return p.webtransport != nil && p.datagrams != nil && ok && tp.MaxDatagramFrameSize > 0 && p.conn.SupportsReliableStreamReset() &&
		(!p.isClient || p.getSetting(settingEnableConnectProtocol) == 1) &&
		p.getSetting(settingH3Datagram) == 1 && (p.getSetting(settingWebTransport17) == 1 || p.getSetting(settingWebTransport) == 1)
}
~~~

第一层要求 QUIC DATAGRAM 和可靠流重置。第二层涉及 HTTP/3 DATAGRAM、WebTransport 设置，客户端还会检查服务端声明的扩展 CONNECT 支持。因此普通 GET 成功不能证明可以建立会话。服务端还应结合应用权限、来源与子协议决定是否给出成功响应。快照的 `permitsOrigin` 在没有自定义检查且缺失 Origin 时允许继续，应用若要求强制来源，应明确制定策略。

## 新数据流如何标出房间

假设 B 的 CONNECT 流 ID 是 4。打开一条双向数据流时，前缀写入信号值 `0x41` 和完整会话 ID 4。前者大于 63，最短 QUIC 变长编码需要两字节，所以实际前缀为 `40 41 04`。单向数据流类型换成 `0x54`。HTTP 数据报的关联前缀则是 `4/4 = 1`，不能直接拿流的前缀来用。

[webtransport/webtransport.go · L231–245](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/webtransport/webtransport.go#L231-L245)

~~~go
typ := BidirectionalStreamType
if uni {
	typ = UnidirectionalStreamType
}
prefix, err := appendVarint(nil, typ)
if err == nil {
	prefix, err = appendVarint(prefix, s.id)
}
if err == nil {
	if w, ok := stream.(interface{ WritePreamble([]byte) error }); ok {
		err = w.WritePreamble(prefix)
	} else {
		_, err = writeAll(stream, prefix)
	}
}
~~~

`s.id` 来自会话，新开流自己的 ID 不会替代它。实现优先使用 `WritePreamble`，下面是 HTTP/3 适配层提供的版本。

[http3/wt_stream.go · L223–229](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/wt_stream.go#L223-L229)

~~~go
func (s *wtOwnedStream) WritePreamble(header []byte) error {
	if err := writeAllHTTP3(s.Stream, header); err != nil {
		return err
	}
	s.writePrefix = uint64(len(header))
	return s.Stream.SetReliableSize(s.writePrefix)
}
~~~

如果发送端刚开流就重置，接收端也要能认出它属于哪个会话。这里把关联前缀长度设置为可靠部分。上例的 `writePrefix` 为 3，之后若通过 `CancelWriteAt` 要求保留四字节应用数据，底层的可靠偏移就会加到 7。这解释了为什么会话协商还检查可靠流重置。

可先运行精确比较 `40 41 04` 的小测试，排除网络和加密干扰。

~~~sh
go test -count=1 -v -run '^TestOpenStreamWritesTypeAndSessionPreamble$' ./webtransport
~~~

## 一个 224 字节写入为何会等待读取

集成测试把每个会话的初始数据额度设为 32，单向、双向流初始名额各为 1。假设该方向尚未消费数据额度，服务端要写 `"payload"` 重复 32 次，即 `7 × 32 = 224` 字节。

<AppFigure kind="webtransport" />

[http3/wt_flow.go · L93–106](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/wt_flow.go#L93-L106)

~~~go
f.mu.Lock()
if available := f.send[kind] - f.used[kind]; available > 0 {
	n = min(n, available)
	f.used[kind] += n
	f.mu.Unlock()
	return n, nil
}
if !f.notified[kind] {
	f.blocked[kind] = true
	f.notified[kind] = true
	f.signal()
}
changed := f.changed
f.mu.Unlock()
~~~

启用会话流控时，`available` 是累计授权减去已用额度。首次 `reserve` 最多批准 32。调用者只把这部分交给 QUIC 流，短写时归还尚未使用的部分，然后继续为余下字节申请。额度为零会登记阻塞并等待更新。即使会话批准，QUIC 流和连接的额度仍然可能挡住写入。

[http3/webtransport_test.go · L145–165](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/webtransport_test.go#L145-L165)

~~~go
payload := bytes.Repeat([]byte("payload"), 32)
result := make(chan error, 1)
go func() {
	_, err := b.Write(payload)
	if err == nil {
		err = b.Close()
	}
	result <- err
}()
select {
case err := <-result:
	t.Fatalf("oversized write didn't wait for credit: %v", err)
case <-time.After(30 * time.Millisecond):
}
data, err := io.ReadAll(other)
if err != nil || !bytes.Equal(data, payload) {
	t.Fatalf("body = %x %v", data, err)
}
if err = <-result; err != nil {
	t.Fatal(err)
}
~~~

客户端暂不读时，测试要求写入与关闭这组操作在 30 ms 内不能完成。随后开始读取，要求全部 224 字节相等且写端正常结束。30 ms 是测试观察窗口，不是协议规定的等待时间。测试还让同一会话的第二条单向流等待至超时，同时确认仍可打开双向流。

另一会话独立收发数据报。第一条会话以代码 42 和 `drained` 结束后，第二条仍能以代码 23 结束。服务器 Handler 在测试中发出 201 后会等会话或请求结束，直接返回将触发会话清理。这里验证的是两端原生实现，浏览器支持还取决于具体版本、证书信任和 Origin 策略。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestWebTransportFlowAndSessions`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/webtransport_test.go#L80)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestWebTransportFlowAndSessions$' ./http3
~~~

**核对依据**　[webtrans-http3-17](https://www.ietf.org/archive/id/draft-ietf-webtrans-http3-17.html) · [quic-reliable-stream-reset-11](https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-11.html) · [http3/README.md](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/README.md) · [http3/webtransport.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/webtransport.go)

现在有了两个可以独立关闭的会话。若一个发布画面、另一个订阅画面，怎样把它们接到同一条轨道，又避免混用编号？一起跟踪[媒体中继的一次对象转发](./moq)。
