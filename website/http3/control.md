# 控制流与 SETTINGS 的解析顺序

同一条连接上，服务器准备把一组响应头压缩进动态表。谁决定这张表最多能占多少空间？**需要解压这一组响应头的客户端**。它在自己的单向控制流里声明接收能力，服务器据此约束发往它的编码器。反方向有独立的声明。双方各自建立一条控制流，并让它在连接存续期间保持打开。

## 顺着六个字节读出一项能力

~~~text
00   04   03   01   40 40
流   帧   长度 ID   值
~~~

1. 解析器刚打开一条单向流，`00` 表示控制流。若已经在请求流的帧边界，同一个字节会表示 DATA。
2. 控制流的第一帧必须是 SETTINGS，类型 `04`。载荷长 `03`，恰好覆盖一个 ID 字节和两个值字节。`00 04 00` 也合法，表示使用默认设置。
3. 设置 `01` 是 [SETTINGS_QPACK_MAX_TABLE_CAPACITY](https://www.rfc-editor.org/rfc/rfc9204.html#section-5)。`40 40` 的最高两位是 `01`，所以按两字节整数解出 64。这个上限既不分配具体表项，也不授权任意数量的阻塞流。实际容量还要看[编码器指令](./qpack)。

<AppFigure kind="control" />

## 并发接流时如何防止第二条控制流

对端可以先写一条流的首字节，稍后才发 SETTINGS。期间又有一条流自称控制流，如何防止两条流都参与初始化？

[http3/http3.go · L479–494](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L479-L494)

~~~go
func (p *peerControlState) handleUniStream(stream *transport.Stream) {
	typ, err := readVarint(stream)
	if err != nil {
		return
	}
	switch typ {
	case streamControl:
		p.mu.Lock()
		duplicate := p.controlSeen
		p.controlSeen = true
		p.mu.Unlock()
		if duplicate {
			p.fail(errStreamCreation, errors.New("http3: duplicate control stream"))
			return
		}
		settings, err := readSettings(stream)
~~~

LQUIC 在锁内读取并置位 `controlSeen`。第一条处理到这里的流只需短暂持锁，随后可以在 `readSettings` 中等待更多字节。第二条即使先收到完整帧，也无法覆盖第一条。若把置位挪到读完整帧之后，两条协程就可能同时通过检查。

[http3/control.go · L132–147](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/control.go#L132-L147)

~~~go
func readSettings(r io.Reader) (map[uint64]uint64, error) {
	typ, err := readVarint(r)
	if err != nil {
		return nil, err
	}
	if typ != frameSettings {
		return nil, errSettingsOrder
	}
	n, err := readVarint(r)
	if err != nil {
		return nil, err
	}
	// Each setting is exactly two QUIC varints, each at most 8 bytes.
	if n > maxSettingsCount*16 {
		return nil, errSettingsSize
	}
~~~

这里开始按帧解析。先验类型，再读长度，最后才会进入参数循环。ID 和值都至多八字节，本地上限 `maxSettingsCount` 为 256，因此超过 4096 字节的声明可以提早拒绝。长度不超限仍要检查参数是否成对、是否有重复 ID。未知设置按扩展规则忽略，重复 ID 则违反协议。

[http3/http3.go · L505–513](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L505-L513)

~~~go
if err = p.encoder.Configure(settings[settingQPACKMaxTableCapacity], settings[settingQPACKBlockedStreams]); err != nil {
	p.fail(errClosedCriticalStream, err)
	return
}
p.mu.Lock()
p.settings = settings
p.mu.Unlock()
p.complete(nil)
p.readControlFrames(stream)
~~~

回到例子，服务器把 64 和未声明时默认的阻塞流数 0 交给本地编码器。存好设置后 `complete(nil)` 通知本地等待者，接着继续读控制帧，例如 GOAWAY。HTTP/3 没有 HTTP/2 那样的 SETTINGS ACK，不能把这次函数调用理解成向网络发送确认。

## 区分帧残缺、帧重复与流重复

[http3/control_test.go · L123–128](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/control_test.go#L123-L128)

~~~go
{"missing", [][]byte{{0, 1, 0}}, errMissingSettings},
{"reserved-setting", [][]byte{{0, 4, 2, 0, 1}}, errSettings},
{"incomplete-setting", [][]byte{{0, 4, 1, 8}}, errFrame},
{"second-settings", [][]byte{{0, 4, 0, 4, 0}}, errFrameUnexpected},
{"second-control", [][]byte{{0, 4, 0}, {0, 4, 0}}, errStreamCreation},
{"second-encoder", [][]byte{{0, 4, 0}, {2}, {2}}, errStreamCreation},
~~~

测试中每个内层字节数组都写进一条新单向流。试着把数据逐字节喂给前面三个阶段。

| 输入 | 最早暴露问题的位置 | 预期连接错误 |
| --- | --- | --- |
| `00 01 00` | 控制流第一帧类型检查 | H3_MISSING_SETTINGS |
| `00 04 01 08` | 载荷长度已读满，却只有 ID 没有值 | H3_FRAME_ERROR |
| `00 04 00 04 00` | 同一控制流后续又读到 SETTINGS | H3_FRAME_UNEXPECTED |
| 两条流各写 `00 04 00` | 第二次认领控制流 | H3_STREAM_CREATION_ERROR |

下方测试用 `expectRemoteH3Error` 验证对端实际返回的错误码。若第一条流正确发完设置就提前关闭，还会失去接收后续控制帧的通道，属于 H3_CLOSED_CRITICAL_STREAM。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestRemoteControlErrors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/control_test.go#L116)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestRemoteControlErrors$' ./http3
~~~

**核对依据**　[RFC 9114 §6.2.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-6.2.1) · [RFC 9114 §7.2.4](https://www.rfc-editor.org/rfc/rfc9114.html#section-7.2.4) · [RFC 9114 §8.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-8.1) · [http3/control.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/control.go)

现在双方知道了对方愿意提供多大的解压空间。回到请求流，先问一个更具体的问题。[Go 的 POST 请求](./fields)中，方法、主机和路径究竟会变成哪些待压缩字段？
