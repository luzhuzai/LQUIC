# Connection ID 的签发与轮换

假设服务端把连接表的键写成“客户端 IP 和端口”。同一部手机换到蜂窝网络后，原来的五元组消失了。新来的包应该交给哪套流、密钥和拥塞状态？QUIC 让收包方事先给对端分发一组可以查到同一连接的标识。只要新包仍能被正确路由和认证，就有机会保留已有状态。

把两端写在纸上。客户端首次选择目标值 D0，同时用 C0 作为源 CID。假设没有 Retry，服务端首个 Initial 用 C0 作目标、S0 作源。以后客户端便能以 S0 为目标。**DCID 是发给对端的路由提示，观察方向不可省略。**

## 谁负责签发、使用和退役 CID

| 事件 | 执行动作的一方 | 对另一端的影响 |
| --- | --- | --- |
| 首个 Initial 提供 S0 | 服务端 | 客户端后续发包用 S0 作目标 |
| NEW_CONNECTION_ID 提供 S1、序号 1 | 服务端 | 客户端获得备用目标 S1 |
| 改用 S1，退役 S0 | 客户端发送 RETIRE_CONNECTION_ID(0) | 服务端回收相应路由 |

序号在每个签发方向独立管理。NEW_CONNECTION_ID 还携带 Retire Prior To 和无状态重置令牌。若 Retire Prior To 为 1，接收方必须停止使用小于 1 的旧序号，并按规则通知退役。不能在以某个 CID 为目标的同一包里退役它。

<CoreFigure kind="cid" />

## 为什么不能只记一个字符串

轮换期会有旧包在路上。同一连接需要同时识别多个本地 CID，且受对端的 active_connection_id_limit 约束。允许零长度 CID 的部署放弃了部分路由能力，不能把普通轮换路径照搬过去。

CID 可以帮助识别同一连接，不证明新地址的可达性，也不代替包认证。跟踪测试时分别标出 CID 改变和路径改变的时刻。只有前者发生时，连接并不一定迁移。

## LQUIC 如何保证“换了一个值，仍是同一连接”

先把上表里的服务端 S0、S1 放到**客户端**视角。它们是对端签发的，所以在客户端 `cidState.peer` 表里。`peerCurrent` 表示当前选择的序号。同一次轮换对服务端来说改变的是本地 CID 的使用情况。若把签发方向弄反，可能会试图从自己的 `local` 表里找备用目标。

### 接收新 CID 时先检查一致性

[internal/transport/cid.go · L134–143](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/cid.go#L134-L143)

~~~go
existing, seen := s.peer[f.Sequence]
if seen && (!bytes.Equal(existing.cid, f.ConnectionID) || !bytes.Equal(existing.token, f.StatelessResetToken)) {
	return nil, nil, errors.New("transport: NEW_CONNECTION_ID changed CID or token for an existing sequence")
}
if seq, ok := s.peerByCID[string(f.ConnectionID)]; ok && seq != f.Sequence {
	return nil, nil, errors.New("transport: NEW_CONNECTION_ID reused a CID")
}
if seq, ok := s.peerTokens[string(f.StatelessResetToken)]; ok && seq != f.Sequence {
	return nil, nil, errors.New("transport: NEW_CONNECTION_ID reused a reset token")
}
~~~

为什么需要三个索引？重传的 NEW_CONNECTION_ID 可能再次携带相同序号。原值完全一致时可以继续按重复通告处理。同一序号改了 CID 或令牌，旧状态就变得含糊。反向索引还会拒绝把已知的值绑定给另一个序号。

乱序也会发生。假设先收到序号 2、Retire Prior To 为 1 的通告，再收到序号 1、Retire Prior To 为 0 的旧通告。`receiveNewPeer` 用 `max(f.RetirePriorTo, s.peerRetirePriorTo)` 保持退役下界只增不减。迟到消息无权恢复 S0。

### 主动轮换时先取备用，再放弃旧值

下面回到 S0 生效且 S1 备用的情形，假设没有强制退役。在 `rotateConnectionIDLocked` 中观察操作次序。

[internal/transport/cid.go · L328–338](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/cid.go#L328-L338)

~~~go
s := c.cids
next, ok := s.sparePeer()
if !ok || uint64(len(s.pendingRetire)) >= 2*s.localLimit {
	return ErrNoSpareCID
}
old := s.peerCurrent
s.retirePeer(old)
s.peerCurrent = next
c.cfg.PeerConnID = bytes.Clone(s.peer[next].cid)
c.queueRetirementLocked(old)
return nil
~~~

没有备用 CID，或尚待处理的退役记录已达代码中的保护上限，函数会先返回 `ErrNoSpareCID`，不破坏旧选择。成功时记录旧序号、标记退役、更新当前序号与发送配置，最后把旧序号交给通知队列。这样之后发送的退役通知能使用新目标 S1。

## 测试里为什么要等

[客户端测试的轮换循环](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/cid_integration_test.go#L143-L159) 连续轮换 5 次。它专门容忍暂时没有备用 CID，在上下文期限内等待补发。每次成功后还会把新 CID 解码成同一服务器标识，最后再传输业务字节。试想只比较两个 CID 是否不同，能否证明它们都被路由到了预期后端？

## 在回环连接上验证多次 CID 轮换

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestPreferredAddressAndRotatingLoadBalancerIDs`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/cid_integration_test.go#L69)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestPreferredAddressAndRotatingLoadBalancerIDs$' ./client
~~~

**核对依据**　[RFC 9000 §5.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-5.1) · [RFC 9000 §18.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-18.2) · [RFC 9000 §19.15](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.15) · [internal/transport/cid.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/cid.go)

---

换掉 S0 后，连接对象里的收包记录还在。下一包只携带编号的低八位，这份记录正好能派上用场。[还原完整包号](./numbers)。
