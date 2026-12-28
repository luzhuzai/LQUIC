# 连接迁移与路径验证

手机从 Wi-Fi 切换到蜂窝网络，源地址变化。另一种常见情形是 NAT 换了源端口，应用根本没有主动换网。接收端看见新地址时，无法只凭五元组判断是不是原连接。

<ProtocolFigure kind="path" />

## 三个不同的问题

1. **属于谁？** DCID 帮助接收端寻找已有状态，再按连接的密钥验证包。可用时，在新路径上使用先前未在其他路径用过的目标 CID，可以减少地址间的关联。
2. **可以回包吗？** 验证方在待验证路径上发送包含不可预测 8 字节数据的 PATH_CHALLENGE。收到者从收到挑战的路径返回相同数据。验证方用匹配响应确认可达性，不要求响应一定从某个地址回来。
3. **能直接沿用发送速率吗？** 新路径的 RTT 和容量可能不同。通常要重新初始化拥塞控制和 RTT 估计，确信只有端口变化等情形有例外。

## 探测和切换要分开

只收到探测帧不代表对端已经切换业务路径。客户端不能在握手确认前主动发起迁移，还要尊重 disable_active_migration。服务端对未验证地址发送的数据量受抗放大限制。路径验证失败也不自动意味着原路径已经失效。

普通迁移保留原有包号空间。要同时使用多条活动路径并分别编号，参见[多路径扩展](../frontier/multipath)。

## 跟一次只换端口的迁移

设客户端从 `192.0.2.10:50000` 换到同一地址的 50001 端口，服务端仍是 `192.0.2.20:443`。下面的地址只作推演。客户端主动调用迁移 API 时，`internal/transport/path.go` 的 `StartPathValidation` 会检查角色、握手确认、并发迁移及对端策略。这个实现还要求备用目标 CID，没有时会请求补充并返回 `ErrNoSpareCID`。

现在站到服务端一侧。如果刚收到的包来自 50001，就把该地址记为候选。只有包含非探测帧、包号又比已记录的非探测包更新，才会设置 `selected`。否则旧路径上的乱序包有可能把业务切回去。即便选中了候选，服务端还要验证能否往这个新地址发包。

## 能收到挑战和能通过 1200 字节数据报是两件事

设新路径只收过 300 字节，尚未向它发送数据。未验证前最多能发 900 字节，不能直接填充到 1200。看 `probePathLocked` 的 `padded` 判断和最后对 `challenges` 的赋值。

[internal/transport/path.go · L145–159](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/path.go#L145-L159)

~~~go
var data [8]byte
if _, err := rand.Read(data[:]); err != nil {
	return err
}
padded := v.local || v.validated || v.sent+1200 <= 3*v.received
err := c.sendPacketLocked(tlsquic.LevelApplication, []wire.Frame{wire.PathChallengeFrame{Data: data}}, padded, v.path, true)
if errors.Is(err, errAmplificationBlocked) {
	v.next = time.Time{} // Retry on new input, not an expired timer.
	return nil
}
if err != nil {
	return err
}
v.challenges[data] = padded
v.next = now.Add(max(200*time.Millisecond, c.currentPTO()))
~~~

在预算够发小包的前提下，服务端可以先发较小的挑战。映射表以随机的 8 字节为键，值表示是否采用足量填充。匹配响应带回的是键，发送方自己还记得当初测试了多大的数据报。

[internal/transport/path.go · L221–233](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/path.go#L221-L233)

~~~go
func (c *Connection) validateResponseLocked(data [8]byte) {
	v := c.paths.candidate
	if v == nil {
		return
	}
	// A response can arrive on any path. Its token identifies the probe route.
	if padded, ok := v.challenges[data]; ok {
		delete(v.challenges, data)
		v.validated = true
		v.fullSize = v.fullSize || padded
		v.next = time.Time{}
	}
}
~~~

第一次匹配让 `validated=true`，但此时 `fullSize=false`。回到上段代码，下一次可以利用已经验证的地址发送填充挑战。只有相应的响应也匹配，才能满足下面的切换条件。

[internal/transport/path.go · L240–252](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/path.go#L240-L252)

~~~go
if !v.fullSize || (!v.local && !v.selected) || c.cids.peer[v.seq].retired {
	return c.probePathLocked(time.Now())
}
old := c.paths.active
c.mtu = mtuState{}
c.paths.active, c.paths.candidate = v.path, nil
if old.Remote.Addr() != v.path.Remote.Addr() || old.Local.Addr() != v.path.Local.Addr() {
	for _, ev := range c.recovery.ResetPath(time.Now()) {
		for _, pkt := range ev.Packets {
			c.requeueLocked(int(ev.Space), pkt.Frames)
		}
	}
}
~~~

这里会清空路径 MTU 状态。比较 `Addr()` 时端口已被去掉，所以刚才的例子不会走 `ResetPath`。如果地址也变了，就重置路径恢复状态，并把返回的待处理帧重新排队。两种变化都不要求重建应用流。

<CoreFigure kind="migration" />

## 怎么证明双方都切换成功

下面的回环测试先保存客户端旧地址与目标 CID，再调用 `Migrate`，要求本地地址变化、远端不变、目标 CID 轮换。接着交换 `after rebinding`，核对服务端所见远端与客户端本地端点相同，最后从服务端反向发送 `migrated` 数据报。该测试验证迁移后双向可用。上面的 300 字节预算属于独立推演。

## 在回环上跑通迁移和反向数据报

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestValidatedMigration`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/transport_integration_test.go#L115)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestValidatedMigration$' .
~~~

**核对依据**　[RFC 9000 §8.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2) · [RFC 9000 §9](https://www.rfc-editor.org/rfc/rfc9000.html#section-9) · [RFC 9000 §9.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-9.4) · [internal/transport/path.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/path.go)

---

新路径没验证成功时，旧连接可能仍可继续。若应用确实决定结束连接，还需要多久才能释放全部状态？[沿关闭时间线找到答案](./close)。
