# TLS 握手状态机与 CRYPTO 重组

在[建连过程](./connect)中，`Accept` 和 `AwaitHandshake` 可能先后返回。要解释中间这段等待，得把一次 TLS 事件拆到 QUIC 的帧偏移上。

服务端发来的证书消息很大，后半段先到。客户端已经能打开这个 Handshake 包，现在能直接交给 TLS 吗？解密只保证这一个包能被打开，TLS 还需要从上一处消费位置开始的连续字节。与此同时，连接可能仍要处理另一级别的包。因此要分别维护每个级别的读写进度。

阅读入口是 transport 的 pumpTLSLocked。它反复调用 NextEvent，把 TLS 产生的事件变成 QUIC 侧的动作。收到 CRYPTO 帧时，还需要按加密级别和偏移重组，再交给 TLS 消费。

## 先分清三个名字

| 名称 | 来源 | 应观察的状态 |
| --- | --- | --- |
| tlsquic.HandshakeDone | 本地 TLS 事件 | 进入 StateEstablished，唤醒等待方 |
| wire.HandshakeDoneFrame | 在线传输的 QUIC 帧 | 由服务端发送，客户端处理确认 |
| HandshakeConfirmed() | 连接查询方法 | 本端是否已确认握手 |

[internal/transport/connection.go · L1293–1307](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1293-L1307)

~~~go
if c.cfg.Role == Server && !c.handshakeDoneSent {
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.HandshakeDoneFrame{}})
	c.handshakeDoneSent = true
	c.handshakeConfirmed = true
	c.recovery.SetHandshakeConfirmed()
	c.recovery.SetPeerAddressValidated()
	c.discardLevelLocked(tlsquic.LevelHandshake)
	c.earlyDiscardAt = time.Now().Add(multiplyDuration(c.currentPTO(), 3))
	if len(c.cfg.NewToken) > 0 {
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.NewTokenFrame{Token: bytes.Clone(c.cfg.NewToken)}})
	}
	if err := c.sendSessionTicketLocked(); err != nil {
		return err
	}
}
~~~

服务端在握手完成分支中排队发送通知、更新恢复器并丢弃握手级密钥。客户端可以在收到这个通知之前已进入 Established。因此把等待 Establish 和等待确认写成同一个断言会混淆两端视角。

## 证书链为什么能跨多个包

遇到 WriteCrypto 事件时，代码沿 c.cryptoWrite[e.Level] 维护该级别发送偏移，按允许大小切块。接收端等待连续字节。如果偏移 900 的片段先到，并不能跳过开头 900 字节直接推进 TLS。下方随机顺序测试验证的是重组层，不单独证明证书验证成功。

## 手算一次跨包的 WriteCrypto

假设当前 Handshake 级别的发送偏移是 0，`MaxDatagramSize=1200`，TLS 在一次事件里给出 2050 字节。这里预留 300 字节空间，因此每个 CRYPTO 片段最多放 900 字节。这个预留量是当前实现的选择。

[internal/transport/connection.go · L1192–1202](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1192-L1202)

~~~go
case tlsquic.WriteCrypto:
	if c.cfg.Role == Client && e.Level == tlsquic.LevelInitial {
		c.clientHello = append(c.clientHello, e.Data...)
	}
	o := c.cryptoWrite[e.Level]
	c.cryptoWrite[e.Level] += uint64(len(e.Data))
	// TLS messages can be larger than one UDP datagram (notably a
	// certificate flight). Split the contiguous CRYPTO stream into
	// independently retransmittable frames sized to leave room for the
	// QUIC header, frame metadata, and AEAD tag.
	chunkSize := min(c.cfg.MaxDatagramSize, 1200) - 300
~~~

`cryptoWrite` 先按整个事件增加到 2050，局部变量 `o` 仍从旧值 0 开始。循环分出三段，偏移依次为 0、900、1800，长度依次为 900、900、250。每段都有自己的偏移，因此中间一段丢失时可以单独补发。

[internal/transport/connection.go · L1210–1219](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1210-L1219)

~~~go
for len(e.Data) > 0 {
	n := len(e.Data)
	if n > chunkSize {
		n = chunkSize
	}
	chunk := append([]byte(nil), e.Data[:n]...)
	c.pending = append(c.pending, queuedFrame{level: e.Level, frame: wire.CryptoFrame{Offset: o, Data: chunk}})
	o += uint64(n)
	e.Data = e.Data[n:]
}
~~~

<EngineeringFigure kind="handshake" />

## 收到第二段时 TLS 为什么没有动作

设到达顺序是中间、开头、末尾。第一次调用只把中间 900 字节缓存起来，`len(b)` 为 0。第二次从 0 开始的空洞补齐，连续前缀一下增长到 1800。第三次再推进 250。一次包到达可能对应零字节或多段合起来的输入。

[internal/transport/connection.go · L886–897](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L886-L897)

~~~go
case wire.CryptoFrame:
	if level == tlsquic.LevelEarly {
		return errors.New("transport: CRYPTO is forbidden in 0-RTT")
	}
	b, err := c.reassembleCrypto(level, x.Offset, x.Data)
	if err != nil {
		return err
	}
	if len(b) > 0 {
		return c.tls.HandleCrypto(level, b)
	}
	return nil
~~~

下方测试用独立的布尔数组作参照。每喂入一个区间，先标记哪些字节已到，再从旧位置向前扫到第一个空洞。它比较的是**本次新交付**的切片。即使最终拼出来的内容正确，提前交付或重复交付一次也会被抓到。

[internal/transport/crypto_rx_test.go · L101–110](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx_test.go#L101-L110)

~~~go
for i := off; i < end; i++ {
	present[i] = true
}
for next < size && present[next] {
	next++
}
if !bytes.Equal(out, data[len(got):next]) {
	t.Fatalf("received [%d,%d) yielded %d bytes, wanted [%d,%d)", off, end, len(out), len(got), next)
}
got = append(got, out...)
~~~

## 再回到客户端的握手确认

连续字节让 TLS 继续处理握手。客户端本地 TLS 完成后，服务端随后发来的 HANDSHAKE_DONE 会走另一条路。检查角色和级别，再观察 `handshakeConfirmed`、恢复器和 Handshake 密钥三个变化。

[internal/transport/connection.go · L1093–1106](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1093-L1106)

~~~go
case wire.HandshakeDoneFrame:
	if c.cfg.Role != Client || level != tlsquic.LevelApplication {
		return errors.New("transport: HANDSHAKE_DONE is only valid for a client at 1-RTT")
	}
	c.state = StateEstablished
	c.signalHandshakeLocked()
	c.handshakeConfirmed = true
	c.recovery.SetHandshakeConfirmed()
	c.recovery.SetPeerAddressValidated()
	c.discardLevelLocked(tlsquic.LevelHandshake)
	if err := c.issueReplacementCIDLocked(); err != nil {
		return err
	}
	return nil
~~~

如果此时把收到 HANDSHAKE_DONE 当成收到另一段 TLS 字节，就解释不了为什么它直接修改恢复器并丢弃旧密钥。回到[握手动画](../experiments/handshake)，分别在客户端 Finished 和 HANDSHAKE_DONE 暂停，对照这两套入口。

## 用随机输入核对每次新增的连续前缀 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestCryptoReassemblyRandomOrdering`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx_test.go#L84)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestCryptoReassemblyRandomOrdering$' ./internal/transport
~~~

握手完成后，回环程序要调用 `OpenStreamSync`。如果这次又等住了，先确认对端给了多少[可打开的流名额](./opening)，再去查业务数据是否排队。

**核对依据**　[internal/tlsquic/conn.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/tlsquic/conn.go) · [internal/transport/crypto_rx.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/crypto_rx.go) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1156) · [RFC 9001 §4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1)
