# TLS 1.3 握手与 QUIC 的确认时机

一次常规证书握手要解决三件事：两端协商密钥，客户端验证目标服务端的身份，双方协商 QUIC 传输参数。TLS 负责前两项的密码学过程。QUIC 将参数放入 TLS 扩展，并通过 CRYPTO 帧可靠地运送握手消息。

<ProtocolFigure kind="handshake" />

## 沿着密钥的可用时间读图

1. 客户端把 ClientHello 放在 Initial。服务端用 Initial 回复 ServerHello。初始密钥可由公开的版本盐和客户端 Initial 的 DCID 推导，无法提供对旁观者的机密性。
2. 双方利用密钥交换结果取得握手密钥。服务端在 Handshake 级别发送 EncryptedExtensions、证书、签名和 Finished 等消息。证书认证场景中，客户端要验证信任链、服务名、签名和握手完整性。
3. 客户端发送自己的 Finished。服务端验证后握手完成并得到确认，再用 1-RTT 的 HANDSHAKE_DONE 通知客户端。

## 为什么读到应用数据仍不能丢掉所有握手状态

读、写密钥的安装有方向性。客户端 TLS 完成与 QUIC 确认握手是不同事件。收到 HANDSHAKE_DONE 足以确认，规范也允许客户端依据确认自身 1-RTT 包的 ACK 提前确认。过早丢弃 Handshake 密钥可能妨碍对端完成最后一程。

CRYPTO 按加密级别独立维护偏移。一次证书发送可能拆进多个包，只有补齐缺口才能把连续握手字节交给 TLS。图把一组消息画成一条箭头，不表示实际包数。到[握手实验](../experiments/handshake)可逐步播放。

## 一段 2150 字节的证书消息会去哪里

设服务端的 Handshake 级别此前已写入 100 字节，TLS 又交来一段 2150 字节的握手数据，最大数据报大小取 1200。现在有两个不同的边界。TLS 按消息解析证书和签名，QUIC 要在每个数据报里为包头和认证标签留出空间。把一条消息绑定到一个包，会让大证书无法发送。QUIC 给连续字节分配偏移，允许接收端先重组再解析。

在 `internal/transport/connection.go` 的 `pumpTLSLocked` 中找 `WriteCrypto` 事件。`o` 取旧偏移 100，`cryptoWrite[Handshake]` 一次推进到 2250，表示下一次事件从哪里续写。Initial 的偏移完全不受影响。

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

这里预留 300 字节是 LQUIC 的分片策略，RFC 没有规定每个 CRYPTO 帧只能装 900 字节。略过只对 Initial 生效的 token 检查，继续看循环。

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

循环每次复制一段交给 `pending`。三个帧的 `(Offset, Length)` 依次是 `(100,900)`、`(1000,900)`、`(1900,350)`。假如接收端已有前 100 字节，第一、三段先到，能连续交给 TLS 的前缀只到 1000。中段补齐后，即使承载它的包号变了，TLS 仍能按字节顺序消费到 2250。这里算出的是帧数，装包和实际发出在后续步骤完成。

<CoreFigure kind="tls" />

## 从 TLS 完成事件到 QUIC 确认帧

同一个循环在 `tlsquic.HandshakeDone` 分支先设置 `StateEstablished` 并调用 `signalHandshakeLocked`。接下来只有服务端走下面这段。

[internal/transport/connection.go · L1293–1299](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1293-L1299)

~~~go
if c.cfg.Role == Server && !c.handshakeDoneSent {
	c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.HandshakeDoneFrame{}})
	c.handshakeDoneSent = true
	c.handshakeConfirmed = true
	c.recovery.SetHandshakeConfirmed()
	c.recovery.SetPeerAddressValidated()
	c.discardLevelLocked(tlsquic.LevelHandshake)
~~~

服务端确认、更新恢复模块、丢弃 Handshake 密钥，并已将通知排入 1-RTT 队列。客户端从线上收到的则是 `wire.HandshakeDoneFrame`。两个名字相似，入口分别属于 TLS 事件与 QUIC 帧处理。

[internal/transport/connection.go · L1093–1101](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1093-L1101)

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
~~~

读下面的回环测试时，沿 `AwaitHandshake → OpenStreamSync → Write("request")` 走，再看服务端读到了什么。测试能证明握手后双向字节可达，单凭 `AwaitHandshake` 返回不能断言此刻通知帧已到。测试客户端用 `InsecureSkipVerify` 配合临时自签证书，因此也没有覆盖真实域名和证书链校验。

## 验证握手后的双向流通信

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestQUICStreamRoundTrip`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/integration_test.go#L23)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestQUICStreamRoundTrip$' .
~~~

**核对依据**　[RFC 9001 §4](https://www.rfc-editor.org/rfc/rfc9001.html#section-4) · [RFC 9001 §4.1](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.1) · [RFC 9001 §5.2](https://www.rfc-editor.org/rfc/rfc9001.html#section-5.2) · [RFC 8446 §4](https://www.rfc-editor.org/rfc/rfc8446.html#section-4) · [internal/tlsquic/conn.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/tlsquic/conn.go)

---

三段证书已经带着各自的偏移发出。如果中间一段迟到，接收端究竟能把多少字节交给 TLS？[追踪 CRYPTO 重组](./crypto)。
