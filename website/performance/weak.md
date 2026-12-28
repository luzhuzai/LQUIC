# 用 UDP 中继复现丢包、乱序和重复

[本机协议栈对照](./compare)记录了特定负载下完成了多少请求。加入中继之后，先不急着比较速度。若一端重复交付了正文，或者故障根本没有触发，耗时再短也无法回答恢复是否正确。

弱网试验先问“到底发生了哪些故障”。随机丢包概率设为 1%，跑很短的请求仍有可能一次都没丢。确定性回归测试应对故障是否触发也做断言。

## 两套故障计划不能混用

| 测试 | 施加故障 | 观察 |
| --- | --- | --- |
| TestUDPLossReorderingAndKeyUpdate | 首个客户端 Initial 和三个大数据包丢失，另有两次乱序、一次重复 | 流内容、密钥更新、反向传输和连接统计 |
| TestHTTP3UDPLoss | 启用故障后，上传和下载每个方向各丢三次、乱序两次、重复两次 | v1/v2 子测试，多个请求及 HTTP/3 字段和数据 |

第二个测试通过本机 UDP 中继分方向计数。预热阶段与故障阶段分开，清理时还会检查暂存的乱序包是否已释放。读代理的计数条件时，不要直接把第几个匹配的数据报写成第几个 QUIC 包号。

<EngineeringFigure kind="weak" />

## 逐个还原代理做过的事

以 HTTP/3 的上行方向为例。先完成一次预热，再确认两个端点使用了预期版本，且 QPACK 动态表容量与可阻塞流数非零。此时才启用故障并发起四条请求。如果不隔开这两段，首次握手重试和应用数据恢复会同时影响结论。

[http3/loss_test.go · L233–242](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L233-L242)

~~~go
for _, p := range []*peerControlState{clientPeer, serverPeer} {
	if p.conn.Version() != version || p.getSetting(settingQPACKMaxTableCapacity) == 0 || p.getSetting(settingQPACKBlockedStreams) == 0 {
		t.Fatal("unexpected QUIC version or disabled QPACK")
	}
}
arm()
result := make(chan error, streams)
for i := range streams {
	go func() { result <- lossExchange(ctx, tr, clientPeer, base, fmt.Sprintf("stream-%d", i), common) }()
}
~~~

接下来给上行方向的每个**符合条件**的数据报分配一个从 1 开始的序号。代理只检查是否已经启用、长度是否大于 800、首字节最高位是否为 0。它没有解密包号，也不了解流偏移。下行使用另一套独立计数。

[http3/loss_test.go · L38–53](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L38-L53)

~~~go
if armed && len(packet) > 800 && packet[0]&0x80 == 0 {
	d.large++
	switch d.large {
	case 3, 14, 27:
		d.dropped++
		return nil
	case 6, 18:
		d.held = bytes.Clone(packet)
		return nil
	case 10, 23:
		if err := send(packet); err != nil {
			return err
		}
		d.duplicated++
	}
}
~~~

第 3 个直接返回，第 6 个保存副本后返回。这里必须复制，因为中继下一次读 UDP 时会复用接收切片。第 10 个分支则先发一遍，故意没有提前返回。结合后半段才能看出三个分支的区别。

[http3/loss_test.go · L54–64](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L54-L64)

~~~go
if err := send(packet); err != nil {
	return err
}
if d.held != nil {
	if err := send(d.held); err != nil {
		return err
	}
	d.held = nil
	d.reordered++
}
return nil
~~~

暂时假设没有其他数据报穿插，前十个匹配输入会被代理按以下次序送出。

~~~text
输入    1  2  3  4  5  6  7  8  9  10
输出    1  2     4  5  7  6  8  9  10  10
~~~

有个容易忽略的边界。若第 6 个之后先到一个 100 字节的小包，它不增加计数，却仍会进入公共发送路径并释放暂存包。因此能保证的是发生一次暂存后交换发送顺序，具体越过了哪一份业务数据要看当时的实际输入。

## 故障发生与恢复成功要分别证明

[http3/loss_test.go · L112–118](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L112-L118)

~~~go
if armed.Load() {
	for name, dir := range map[string]*lossDirection{"upload": &upload, "download": &download} {
		if dir.dropped != 3 || dir.reordered != 2 || dir.duplicated != 2 || dir.held != nil {
			t.Errorf("%s incomplete fault schedule: dropped=%d reordered=%d duplicated=%d", name, dir.dropped, dir.reordered, dir.duplicated)
		}
	}
}
~~~

清理时核对两个方向各自的三次丢弃、两次交换、两次重复以及没有遗留的暂存包。如果缩短负载导致从未走到第 27 个合格包，即使 HTTP 全部成功也过不了这个检查。

[http3/loss_test.go · L281–291](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L281-L291)

~~~go
defer resp.Body.Close()
body := resp.Body.(*messageBody)
if resp.StatusCode != 200 || body.peer != peer || body.stream.ReceiveOffset() >= uint64(len(common)/2) || resp.Header.Get("X-ID") != id ||
	resp.Header.Get("X-Shared") != common || resp.TLS == nil || len(resp.TLS.VerifiedChains) == 0 || resp.TLS.NegotiatedProtocol != alpnH3 {
	return fmt.Errorf("%s: invalid headers or connection (status %d)", id, resp.StatusCode)
}
got, err := io.ReadAll(io.LimitReader(resp.Body, int64(len(payload)+1)))
if err != nil || !bytes.Equal(got, payload) || resp.Trailer.Get("X-Final") != id {
	return fmt.Errorf("%s: length=%d trailer=%q err=%v", id, len(got), resp.Trailer.Get("X-Final"), err)
}
return nil
~~~

接收端同时核对连接、响应头、正文和尾部字段。`LimitReader` 的上限故意比预期多 1，若多交付一个字节也会让比对失败。再看[传输层统计断言](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L257-L260)，只要求连接仍建立且有过判丢。代理丢弃次数和端点判丢次数分属两个观察点，迟到的包也可能曾被发送方判丢。

## 如何把回归测试扩展到真实链路

先保留无故障对照，逐一改变延迟、抖动、随机丢包、连续丢包和带宽。固定消息、并发与种子，记录完成率、恢复等待和有用载荷吞吐。再换多个种子报告分布。路径切换应单列，防止将重新验证的等待误归为拥塞控制。

本机测试验证特定故障序列下能完成传输。它不模拟无线调度、蜂窝切换或真实排队分布。要分析首次握手丢失，另跑[第三部分的根包测试](../source/retransmit)。

## 分别运行 v1 和 v2 的 HTTP/3 故障测试 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestHTTP3UDPLoss`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go#L123)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestHTTP3UDPLoss$' ./http3
~~~

这里的中继始终知道报文该送给哪一个服务端。若入口后面换成一组后端，客户端源端口又可能改变，怎样把后续包交给仍持有连接状态的那台机器？从 [QUIC-LB 的可路由 CID](../frontier/lb)继续。

**核对依据**　[loss_integration_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/loss_integration_test.go) · [http3/loss_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/loss_test.go) · [RFC 9002 §6](https://www.rfc-editor.org/rfc/rfc9002.html#section-6)
