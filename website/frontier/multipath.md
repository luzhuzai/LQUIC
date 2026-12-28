# Multipath QUIC 的路径调度与确认

**版本边界**　Multipath QUIC 已发布为 RFC 10069。课程快照 README 按 draft-21 标注。以下用标准解释设计，用快照检查具体行为。回环测试没有覆盖与另一套 RFC 10069 实现的完整互操作。

## 包号可以重复，流偏移为什么不能重新开始

设手机同时有 Wi-Fi 和蜂窝网络。在基本迁移中，应用数据可以从旧路径转移到新路径。多路径扩展还允许在同一时间调度多条路径。假设在同一条流上发送 2000 字节，简化为下面两个包。

| 路径 | 应用数据包号 | 流偏移区间 | 假设到达时间 |
| --- | --- | --- | --- |
| 0 | 10 | `[0, 1000)` | 60 ms |
| 1 | 10 | `[1000, 2000)` | 15 ms |

在 15 ms 时，接收端可以确认路径 1 的 PN 10，却还不能从流开头交付数据。直到 60 ms 补齐缺口，后半段已在重组缓存里等了 45 ms。**包号用于路径上的发送与恢复，流偏移用于连接内的字节重组**。因此使用两条链路并不保证小文件更快。

PATH_ACK 携带被确认的路径 ID。即便确认从路径 0 回来，也可以确认路径 1 上的发送记录。此时测到的时间混合了去程和回程两条路径。不同路径的包保护还要按[规范的 nonce 计算规则](https://www.rfc-editor.org/rfc/rfc10069.html#section-2.4)区分相同包号。

<AppFigure kind="multipath" />

## 第一步，申请和验证新路径

快照测试让客户端配置 `MaxPaths: 2` 和 `RoundRobin`。已有路径 0，还要双方协商成功、对端提供适合新路径的 CID，并完成可达性验证。

[internal/transport/multipath.go · L300–318](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/multipath.go#L300-L318)

~~~go
var waiting *mpRoute
for id := uint64(1); id <= uint64(len(c.mp.routes)); id++ {
	r := c.mp.routes[id]
	if r.closed || r.path != (Path{}) {
		continue
	}
	if len(r.ids.peer) == 0 {
		if waiting == nil {
			waiting = r
		}
		continue
	}
	r.path = path
	r.probe = c.newPathProbeLocked(path, true)
	if err := c.probeExtraLocked(r, time.Now()); err != nil {
		c.closeExtraLocked(r, true, 0)
		return 0, err
	}
	return multipath.PathID(id), nil
~~~

进入这里前已经检查握手、角色和地址等条件。循环从 ID 1 开始，跳过关闭或已有地址的记录。如果尚缺对端 CID，暂记为 `waiting`。有了 CID 才能绑定地址并开始探测。发出探测只代表验证开始，因此测试还会等服务端观察到 `PathValidated`。

## 第二步，选择发送路径并按 PATH_ACK 查找记录

[internal/transport/multipath.go · L779–794](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/multipath.go#L779-L794)

~~~go
func (c *Connection) sendScheduledLocked(frame wire.Frame) error {
	c.updateMetricsLocked()
	info, err := c.mp.scheduler.SelectPath()
	if err != nil {
		return err
	}
	r := c.mp.routes[uint64(info.ID)]
	send := func(r *mpRoute) error {
		if r == nil {
			return c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{frame}, false, c.paths.active, false)
		}
		return c.sendExtraLocked(r, frame, false, false)
	}
	err = send(r)
	if !errors.Is(err, errCongestionBlocked) && !errors.Is(err, errPacingBlocked) {
		return err
~~~

调度器先根据更新后的指标选路径。这里的 `nil` 路由对应主路径，其余交给 `sendExtraLocked`。若遇到拥塞窗口或发送节奏限制，函数后续还会尝试其他已验证路径，所以轮询策略并不承诺抓包时看到严格的一比一交替。

[internal/transport/multipath.go · L602–610](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/multipath.go#L602-L610)

~~~go
case wire.PathAckFrame:
	r := m.routes[x.PathID]
	if x.PathID != 0 && r == nil {
		return errors.New("multipath: ACK for unknown path")
	}
	if r != nil && r.closed {
		return nil
	}
	return c.handleAckLocked(level, 2, wire.AckFrame{LargestAcked: x.LargestAcked, Delay: x.Delay, Ranges: x.Ranges, ECN: x.ECN}, r)
~~~

再代入例子中的 `PathID=1`。这里按帧内的 ID 取得 `r`，把确认范围连同该路由交给恢复逻辑。若误用承载 ACK 的返回路径，就可能把仍未到达的路径 0 上的 PN 10 从在途记录中移除。

## 分别验证路径协商、传输和弃用

[client/multipath_test.go · L53–62](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/multipath_test.go#L53-L62)

~~~go
id, err := cl.AddPath(ctx, nil)
if !enabled {
	if !errors.Is(err, multipath.ErrUnsupported) || a.MultipathNegotiated() {
		t.Fatal("absent peer parameter did not disable MP")
	}
	return
}
if err != nil || id != 1 {
	t.Fatalf("add path %d: %v, client %v, server %v, paths %+v %+v", id, err, a.Err(), b.Err(), a.Paths(), b.Paths())
}
~~~

`fallback` 子用例关闭对端支持，要求新增路径返回 `ErrUnsupported` 且协商标志为假。`negotiated` 要求成功并返回路径 1。此时仍不能推断业务数据曾走过它。

[client/multipath_test.go · L112–126](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/multipath_test.go#L112-L126)

~~~go
if a.Paths()[1].PacketsSent < 12 || b.Paths()[1].PacketsReceived < 12 {
	t.Fatalf("data not striped: %+v %+v", a.Paths(), b.Paths())
}
if err = a.SetPathBackup(id, true); err != nil {
	t.Fatal(err)
}
wait(b, multipath.PathBackup)
if err = a.SetPathBackup(id, false); err != nil {
	t.Fatal(err)
}
wait(b, multipath.PathValidated)
if err = a.ClosePath(id, 0); err != nil {
	t.Fatal(err)
}
wait(b, multipath.PathAbandoned)
~~~

测试在一条流上发送并逐字节核对 `"multi"` 重复 18000 次的结果，共 90000 字节。它还要求第二条路径上的发送与接收包计数各至少为 12，继续检查备用、恢复和弃用状态。弃用路径 1 后，再申请不能复用这个已弃用的 ID，剩余路径还得送达 `still live` 数据报。

路径计数包含协议流量，无法直接告诉我们各路径究竟承载多少业务字节。若要比较轮询与单路径，记录每个 STREAM 区间、发送路径和应用可读时间，再同时比较吞吐及首个缺口等待时间。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestMultipathUDP`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/multipath_test.go#L18)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestMultipathUDP$' ./client
~~~

**核对依据**　[RFC 10069 §2](https://www.rfc-editor.org/rfc/rfc10069.html#section-2) · [RFC 10069 §4.1](https://www.rfc-editor.org/rfc/rfc10069.html#section-4.1) · [quic-multipath-21](https://www.ietf.org/archive/id/draft-ietf-quic-multipath-21.html) · [internal/transport/multipath.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/multipath.go) · [client/multipath_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/multipath_test.go)

两段流数据可能因为到达时间相差 45 ms 而互相等待。如果后发的位置已经取代旧位置，能否跳过这个缺口？接着看[保留消息边界的 DATAGRAM](./datagram)。
