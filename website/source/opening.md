# 开流时如何分配编号和等待名额

[握手](./handshake)完成了，客户端就能立刻写请求吗？通常它还得取得一条双向流。若对端暂时只允许开一条，第二次 `OpenStreamSync` 就可能等待。此时连接级的发送字节额度再多也帮不上忙。

## 为什么第二条双向流编号是 4

[流 ID 的低两位](https://www.rfc-editor.org/rfc/rfc9000.html#section-2.1)分别标识发起方和方向。固定这两位后，每增加一个同类编号就要加 4。

| 发起者 | 双向 | 单向 |
| --- | --- | --- |
| 客户端 | 0、4、8 | 2、6、10 |
| 服务端 | 1、5、9 | 3、7、11 |

服务端给客户端的双向流累计上限为 1 时，编号 0 可以开，4 还不行。流 0 结束也不能直接重复使用它的 ID。对端把 [MAX_STREAMS](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.11) 提高到 2 后，客户端才能取出 4。再次收到 2 并不会平白多出两个名额。

[internal/transport/connection.go · L1952–1963](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1952-L1963)

~~~go
if c.openedLocalBidi+c.reserved[0] >= c.peerMaxStreamsBidi {
	if c.openedLocalBidi < c.peerMaxStreamsBidi {
		return 0, ErrPeerStreamLimit
	}
	if !c.hasBidiStreamsBlocked || c.lastBidiStreamsBlocked != c.peerMaxStreamsBidi {
		c.pending = append(c.pending, queuedFrame{level: tlsquic.LevelApplication, frame: wire.StreamsBlockedFrame{Bidirectional: true, Limit: c.peerMaxStreamsBidi}})
		c.lastBidiStreamsBlocked = c.peerMaxStreamsBidi
		c.hasBidiStreamsBlocked = true
		_ = c.flushLocked()
	}
	return 0, ErrPeerStreamLimit
}
~~~

看第一个条件。已经打开的 `openedLocalBidi` 和已通知其他等待者的 `reserved[0]` 都要占名额。若仅仅是别人预订了最后一份，本地调用直接返回限制错误。若已用完对端上限，还会检查是否需要排入 STREAMS_BLOCKED。同一个上限下，每次重试都重复排帧只会增加负担。

[internal/transport/connection.go · L1964–1973](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1964-L1973)

~~~go
id := c.nextLocalBidiID
c.nextLocalBidiID += 4
c.openedLocalBidi++
c.hasBidiStreamsBlocked = false
if _, err := c.streamManager.Open(id, true, true); err != nil {
	return 0, err
}
c.streamManager.UpdateSendStreamLimit(id, c.peerTP.InitialMaxStreamDataBidiRemote)
c.streamManager.ExtendReceiveStreamLimit(id, c.cfg.TransportParameters.InitialMaxStreamDataBidiLocal)
return id, nil
~~~

检查通过才取出下一个 ID，同时设置这条流的收发字节上限。这里要从**给出参数的一方**理解 Remote。客户端发起的双向流对于服务端是远端发起的，所以客户端发送时查看对端的 `InitialMaxStreamDataBidiRemote`。

## 名额已发出，调用者却取消了

开流的阻塞接口会把暂时无法满足的请求放到等待队列。接下来的测试换成**服务端单向流**，第一个编号是 3。让 A、B 依次等待，对端只提高一次上限。现在取消 A，B 还得等下一个 MAX_STREAMS 吗？

<EngineeringFigure kind="opening" />

[internal/transport/stream_accept.go · L138–152](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept.go#L138-L152)

~~~go
func (c *Connection) wakeOpenersLocked(i int) {
	opened, limit := c.openedLocalBidi, c.peerMaxStreamsBidi
	if i == 1 {
		opened, limit = c.openedLocalUni, c.peerMaxStreamsUni
	} else if c.earlyIndex < c.earlyCount && c.state < StateClosing {
		return
	}
	for c.creditChanged[i] != nil && (c.state >= StateClosing || opened+c.reserved[i] < limit) {
		w := c.creditChanged[i]
		c.unlinkOpenerLocked(i, w)
		w.reserved = true
		c.reserved[i]++
		close(w.ready)
	}
}
~~~

`i = 1` 选择单向流。在连接正常工作时，每唤醒一人，代码就先增加 `reserved[i]`，再关闭这个人的 `ready` 通道。此时没有实际分配流 ID。若现在有第三个调用者插入，也不能把刚留给 A 的位置拿走。

[internal/transport/stream_accept.go · L187–201](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept.go#L187-L201)

~~~go
c.mu.Unlock()
select {
case <-ctx.Done():
case <-c.closed:
case <-w.ready:
}
c.mu.Lock()
if c.perf != nil {
	c.perf.StreamCreditWait.record(time.Since(start))
}
if w.reserved {
	c.reserved[i]--
} else {
	c.unlinkOpenerLocked(i, w)
}
~~~

A 被唤醒后要重新拿锁。若已经有预留，就扣回计数，否则把自己从等待队列移除。即使取消信号和就绪信号同时到达，也会在下面这次循环的开头再检查取消状态。

[internal/transport/stream_accept.go · L161–172](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept.go#L161-L172)

~~~go
c.mu.Lock()
defer c.mu.Unlock()
for {
	if err := ctx.Err(); err != nil {
		c.wakeOpenersLocked(i)
		return nil, err
	}
	id, err := c.openStreamLocked(uni)
	if err == nil {
		st, _ := c.streamManager.Get(id)
		return &Stream{conn: c, inner: st}, nil
	}
~~~

A 发现 `ctx.Err()`，在退出前再试着唤醒下一人。B 获得机会后，开出的仍是 3。取消一次等待没有消耗任何编号。

## 怎样确定取消发生在正确时刻

[internal/transport/stream_accept_test.go · L200–218](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/stream_accept_test.go#L200-L218)

~~~go
waiters(1)
second := make(chan *Stream, 1)
go func() { st, _ := c.OpenUniStreamSync(ctx); second <- st }()
waiters(2)
c.mu.Lock()
c.grantStreamsLocked(true, 1)
stop()
if c.reserved[1] != 1 || c.creditChanged[1] == nil {
	c.mu.Unlock()
	t.Fatal("grant woke too many waiters")
}
c.mu.Unlock()
if err := <-firstDone; !errors.Is(err, context.Canceled) {
	t.Fatal(err)
}
select {
case st := <-second:
	if st == nil || st.ID() != 3 {
		t.Fatal("lost reservation")
~~~

测试先等两人都排好队，再持有连接锁提高上限并取消 A。这样 A 没有机会抢先完成开流。若直接在锁外等待几毫秒再取消，测试的含义就可能变成“第一条流已经开好了，第二条还在等”。单看是否超时，无法区分这两种时序。

~~~sh
go test -count=1 -v -run '^(TestCanceledStreamReservationTransfersCredit|TestOpenWaitersWakeOnSingleGrant)$' ./internal/transport
~~~

第二个测试将上限一次提高到 12，核对返回的 12 个编号互不重复且低两位均为 3。它没有要求 12 个 goroutine 按启动次序返回。把这个差别带回客户端，假设编号 0 已经拿到，接下来该看[写入能预留多少字节](./queue)。
