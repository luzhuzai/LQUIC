# RESET_STREAM_AT 如何保住流的前缀

[数据报](./datagram)可以不等过期内容重发，但有时一条消息的开头不能丢。设一条单向流先写所属会话的编号，再写很快就会过时的数据。发送端想停下，接收端却仍需要认出这条流属于谁。普通 RESET_STREAM 不能保证丢失的开头还会补齐。快照按可靠流重置草案 draft-11 支持指定一个必须可靠送达的前缀。

## 十二个应用字节，两个不同的边界

先假设没有任何额外前缀，应用写入 `head-and-end`，共 12 字节。随后要求至少保住 `head`，并用错误码 42 终止发送方向。

<AppFigure kind="reset" />

- **Reliable Size 为 4**，覆盖偏移区间 `[0, 4)`。若其中还缺 `ad`，发送端仍须保留恢复它们的能力。
- **Final Size 为 12**，表示这个方向最终占用的流偏移范围。重置不会让已经写出的后八字节从连接流控里消失。
- **实际读到的内容**取决于重置和数据的到达时序。如果接收应用已经读到 `head-and`，协议不会收回多读的部分。正常接收前缀后会得到重置错误，不能把它当成正常 EOF。

## 发送端怎样只保留必要的重发

[internal/transport/reliable_reset.go · L63–74](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/reliable_reset.go#L63-L74)

~~~go
func (c *Connection) resetSendLocked(st *streams.Stream, code uint64, size *uint64) error {
	if code > wire.MaxVarInt || size != nil && *size > wire.MaxVarInt {
		return wire.ErrValueRange
	}
	if size != nil && *size > 0 && !c.peerTP.ResetStreamAt {
		return ErrReliableResetUnavailable
	}
	reliable, final, changed, err := st.BeginReset(code, size)
	if err != nil || !changed {
		return err
	}
	id := st.ID()
~~~

非零可靠长度要求对端已声明能力。未协商时，快照返回 `ErrReliableResetUnavailable`，防止应用误以为前缀会被保证。`BeginReset` 交回可靠边界和最终大小，下面再修改恢复记录。

[internal/transport/reliable_reset.go · L75–88](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/reliable_reset.go#L75-L88)

~~~go
// Retain obligations for bytes below the committed prefix in every
// outstanding packet, including PTO copies and independent MP paths.
edit := func(v any) any {
	switch f := v.(type) {
	case wire.StreamFrame:
		if f.StreamID != id {
			return f
		}
		if f.Offset >= reliable || len(f.Data) == 0 {
			return nil
		}
		f.Data = f.Data[:min(uint64(len(f.Data)), reliable-f.Offset)]
		f.Fin = false
		return f
~~~

把边界 4 代入。如果某条待恢复记录从偏移 2 开始，长度为 5，就只保留 `min(5, 4−2) = 2` 个字节，也就是 `ad`。从偏移 4 开始的记录则不再承担重发义务。已经发到网上的包不能被修改，这里改变的是未来恢复什么。快照还会遍历[多路径](./multipath)的恢复状态，避免另一条路径保留过期副本。

## 接收端在哪一步计算流控

[internal/streams/reset.go · L18–35](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reset.go#L18-L35)

~~~go
if reliable > finalSize || s.finalSize != nil && *s.finalSize != finalSize || finalSize < s.readOffset {
	return ErrFinalSize
}
oldLimit := finalSize
if s.resetCode != nil {
	oldLimit = s.reliableSize
	if *s.resetCode != code {
		return ErrResetState
	}
	reliable = min(reliable, s.reliableSize)
}
if err := s.manager.receiver.OnFinalSize(s.id, finalSize); err != nil {
	return err
}
s.finalSize, s.resetCode, s.reliableSize = &finalSize, &code, reliable
if reliable <= s.readOffset {
	s.discardBufferedLocked()
} else if removed := s.buffer.truncate(reliable, oldLimit); removed > 0 {
~~~

先拒绝可靠长度大于最终大小、前后最终大小冲突等不合法组合。若有多个重置信号乱序到达，代码保留较小的可靠边界。随后提交给 `OnFinalSize` 的是完整的 `finalSize`。只有在这一步之后，才按可靠长度处理缓存后缀和读取进度。

## 实际会话还会多出三个字节

现在把例子放回 WebTransport。假设会话 ID 为 4，单向流前缀是 `40 54 04`，其中前两字节编码单向流类型 `0x54`。应用写入的 `head` 从 QUIC 流偏移 3 才开始。

[http3/wt_stream.go · L259–268](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/wt_stream.go#L259-L268)

~~~go
func (s *wtOwnedStream) CancelWriteAt(code, reliable uint64) error {
	if reliable >= (1<<62)-s.writePrefix {
		return errors.New("http3: WebTransport reset offset exceeds 62 bits")
	}
	err := s.Stream.CancelWriteAt(code, s.writePrefix+reliable)
	if err == nil {
		s.complete(false, true)
	}
	return err
}
~~~

应用执行 `CancelWriteAt(42, 4)`，适配层要把偏移换算成 `3 + 4 = 7`。假设完整写入了这 12 字节且没有其他内容，底层的 Final Size 就是 15。只用 4 会保住会话前缀和一个字母 `h`，无法满足应用约定。

[http3/webtransport_test.go · L205–221](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/webtransport_test.go#L205-L221)

~~~go
if _, err = io.WriteString(tx, "head-and-end"); err != nil {
	t.Fatal(err)
}
if err = tx.CancelWriteAt(42, 4); err != nil {
	t.Fatal(err)
}
rx, err := s.AcceptUniStream(ctx)
if err != nil {
	t.Fatal(err)
}
p, err := io.ReadAll(rx)
if err == nil || !bytes.HasPrefix(p, []byte("head")) {
	t.Fatalf("reliable bytes = %q %v", p, err)
}
if code, ok := rx.ResetCode(); !ok || code != 42 {
	t.Fatalf("reset code=%x %v", code, ok)
}
~~~

测试断言读取以 `head` 开始，并且返回错误、错误码为 42。要特别看 `bytes.HasPrefix`，它没有要求结果恰好四个字节。测试随后再开一条单向流并传送 12 字节，验证丢弃后缀后会话额度仍能周转。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)中运行，分别在适配层和 `resetSendLocked` 比较传入长度。

~~~sh
go test -count=1 -v -run '^TestWebTransportReliableReset$' ./http3
~~~

**核对依据**　[可靠流重置 draft-11](https://www.ietf.org/archive/id/draft-ietf-quic-reliable-stream-reset-11.html) · [WebTransport over HTTP/3 draft-17](https://www.ietf.org/archive/id/draft-ietf-webtrans-http3-17.html) · [RFC 9000 §4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5)

刚才为了算偏移，暂时假定关联前缀是 `40 54 04`。下一课从[扩展 CONNECT 和会话](./webtransport)出发，解释这个 4 的来源，以及为什么还需要独立的会话额度。
