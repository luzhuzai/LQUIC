# Stream 多路复用与隐式开流

一条连接中可以并发传输多条有序字节流。应用看到的读写方向由流 ID 和本地角色共同决定。最低位 0 表示客户端发起，1 表示服务端发起。次低位 0 是双向，1 是单向。

| ID 序列 | 发起者 | 谁能发送 |
| --- | --- | --- |
| 0、4、8 | 客户端 | 双方 |
| 1、5、9 | 服务端 | 双方 |
| 2、6、10 | 客户端 | 仅客户端 |
| 3、7、11 | 服务端 | 仅服务端 |

## 第一次看到 ID 8 代表什么？

在允许开至少三条相应流的前提下，收到客户端流 8 上的首段数据意味着编号更小的同类流 0、4 也已经打开。它们未必已发送字节。若服务端只给了两个客户端双向流的累计名额，8 就越界，不能因当前只看到一个活跃流而放行。

MAX_STREAMS 是某一类流可累计打开的个数上限。关闭流不会让原 ID 恢复可用。对端可以提升上限，让发起方用后续 ID 建立新流。

## 一个 FIN 能结束什么？

双向流的发送和接收方向各有独立状态。客户端发 FIN 后仍可以读取服务端的响应。RESET_STREAM 终止自己的发送方向，STOP_SENDING 请求对端停止发送。两条流即使偏移相同，重组状态也各自维护。

在[多路复用实验](../experiments/mux)中交换到达顺序，区分已经缓存和现在能读两种状态。

## 为什么流 8 可读，应用却还在等流 0

假设流 0 的 `[0,4)` 丢失，随后到达两帧，分别承载流 0 的 `[4,8)` 和流 8 的 `[0,3)`。前者只能缓存，后者已经有连续前缀。若应用正在阻塞读取流 0，能否立即处理流 8？

传输层已具备单独交付流 8 数据的条件，但应用还要取得流对象，并安排独立读取。若单个循环对每条流先 `ReadAll` 到 EOF 再接受下一条，流 0 仍会把应用卡住。这里同时存在包到达顺序、每条流的字节顺序、API 返回流对象的顺序。它们可以各不相同。

<CoreFigure kind="streams" />

## 从 ID 8 找到第 3 条流

服务端首次看到流 8 时，`internal/transport/connection.go` 的 `getOrOpenPeerReceiveStreamLocked` 先排除由本地发起却不存在的流，再根据次低位挑选上限。

[internal/transport/connection.go · L1987–2001](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1987-L2001)

~~~go
if streamInitiatedByLocal(c.cfg.Role, id) {
	return nil, errStreamState
}
limit := c.localMaxStreamsBidi
if id&2 != 0 {
	limit = c.localMaxStreamsUni
}
if id>>2 >= limit {
	return nil, errStreamLimit
}
canRead, canWrite := streamDirections(c.cfg.Role, id)
if !canRead {
	return nil, errStreamState
}
return c.createPeerStreamLocked(id, canWrite)
~~~

右移两位得到从零开始的序号 2。上限 2 时 `2 >= 2` 成立，返回 `errStreamLimit`。上限 3 时通过。若将 ID 换成 10，序号仍是 2，却要对照单向流上限，服务端也只能读。

## 隐式打开一百万条流要分配一百万个对象吗

`internal/transport/stream_accept.go` 用两个整数分别记录同类流已打开的数量和应用已接受的数量。观察到 8 时，`notePeerStreamLocked` 把双向流的 `opened` 推进到 3，重复到达不会使计数再加一。

[internal/transport/stream_accept.go · L18–24](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept.go#L18-L24)

~~~go
func (c *Connection) notePeerStreamLocked(id uint64) {
	in := &c.incoming[id>>1&1]
	if n := id>>2 + 1; n > in.opened {
		in.opened = n
		c.signalAcceptLocked(id&2 != 0)
	}
}
~~~

服务端调用 `AcceptStream` 时 `typ=0`，`accepted` 从零起步。下面这段按需计算下一个 ID，先查找提前回收但尚未交给应用的流，必要时再取出或创建对象。

[internal/transport/stream_accept.go · L67–81](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept.go#L67-L81)

~~~go
in := &c.incoming[typ>>1]
if in.accepted < in.opened {
	id := in.accepted<<2 | typ
	st, ready := c.reapedIncoming[id]
	if !ready {
		var err error
		st, err = c.getOrOpenPeerReceiveStreamLocked(id)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
	} else {
		delete(c.reapedIncoming, id)
	}
	in.accepted++
~~~

三次调用依次得到 0、4、8。若流 4 从未承载数据，也能取得它的对象，但读操作可能等待。下面的测试特意用 `wire.MaxVarInt−3` 这个巨大的客户端双向流 ID，首先断言流 4 **尚未分配**，再验证按序接受 0、4、8、12、16，且流 8 上先到的停止码 3 仍可查询。它还单独验证了单向流 2、6、10 的顺序。

## 用稀疏 ID 验证接受顺序

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestImplicitOpenInOrderWithSparseIDs`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept_test.go#L15)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestImplicitOpenInOrderWithSparseIDs$' ./internal/transport
~~~

**核对依据**　[RFC 9000 §2.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1) · [RFC 9000 §2.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.2) · [RFC 9000 §2.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.4) · [RFC 9000 §3](https://www.rfc-editor.org/rfc/rfc9000.html#section-3) · [internal/transport/stream_accept.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept.go)

---

流 8 可以越过流 0 的空洞独立读取，两者却仍占用同一份连接额度。缺口也占这份额度吗？[计算单流与连接用量](./flow)。
