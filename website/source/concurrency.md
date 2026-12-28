# 并发收包与跨流缓冲预算

[定时器调度](./timers)解决了何时推进某条连接的问题。现在假设同一时刻还有 UDP 输入到达，应用也在读另一条流。它们怎样共享状态，又怎样归还缓冲？

把网络并发拆成两个问题。哪个执行单元可以改变状态？一块内存在什么时候能复用？如果只回答前者，程序即使没有明显的锁冲突，也可能读到被覆盖的包内容。

## 看服务端的交接

[server/packet_loop.go · L23–36](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go#L23-L36)

~~~go
func readPackets(ctx context.Context, socket *udpio.Socket, input chan<- udpInput) {
	for {
		buf, remote, ecn, err := socket.ReadDatagram()
		select {
		case input <- udpInput{socket, buf, remote, ecn, err}:
		case <-ctx.Done():
			udpio.ReleaseDatagram(buf)
			return
		}
		if err != nil {
			return
		}
	}
}
~~~

这个快照在每个绑定套接字上运行读取协程，由一个 packetLoop 消费输入并协调计时工作。成功送入通道后，消费者负责释放。若取消分支胜出，读取方自己归还。传递切片只复制描述符，不会复制底层字节。

连接的密钥、包号和队列由连接级同步保护。流对象还维护自己的读写状态。跨流共享的接收总预算必须在并发下统一预留，否则两条流各自看到剩余 100 字节，都可能成功写入 80。

## 两个流同时争最后一份内存

设管理器允许缓存 64 字节，已用 39。流 A 和 B 各自得到 13 个不同的新字节，只看本流，两次写入都合法。假如两边都先读取 39 并独立判定，再各加 13，实际占用就会是 65。即使“读”和“加”分别是原子操作，检查与提交之间仍有空隙。

[internal/streams/streams.go · L147–163](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L147-L163)

~~~go
func (m *Manager) reserveBuffer(n uint64) bool {
	for {
		used := m.buffered.Load()
		if n > m.config.MaxBufferedBytes-used {
			return false
		}
		if m.buffered.CompareAndSwap(used, used+n) {
			return true
		}
	}
}

func (m *Manager) releaseBuffer(n uint64) {
	if n != 0 {
		m.buffered.Add(-n)
	}
}
~~~

<EngineeringFigure kind="concurrency" />

逐轮代入。两边读到 `used=39`，都通过第一关。A 把 39 改成 52 后，B 的比较交换发现当前值已经不是 39，回到循环重新读。若期间没有释放，第二次只剩 12 字节，B 返回 false。若 A 已消费释放，B 可以重试成功。因此测试不该断言某个固定流必然失败。

## 预留成功之后谁负责归还

[乱序重组](./reassembly)用 `added` 计算真正新增的字节。把一段与现存内容重叠的帧按原始长度计费，会在乱序和重发时虚增占用。预留成功还不是最终提交，后续记录流控状态失败时要走回滚。

[internal/streams/streams.go · L261–269](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L261-L269)

~~~go
if added > 0 && !s.manager.reserveBuffer(added) {
	return ErrBufferLimit
}
if err := record(); err != nil {
	if added > 0 {
		s.manager.releaseBuffer(added)
	}
	return err
}
~~~

成功路径上，应用读走 n 字节时分别扣减单流和共享计数。这里的缓冲用量是逻辑字节数，内存块尺寸、位图和对象池保留的空间不能从这个值直接推算。

[internal/streams/streams.go · L333–343](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go#L333-L343)

~~~go
s.receivedUnique -= uint64(n)
if s.receivedUnique != 0 {
	s.signalReadable()
}
s.manager.releaseBuffer(uint64(n))
if s.receivedUnique == 0 && s.finalSize != nil {
	if *s.finalSize <= 8*blockSize && len(s.buffer) == 0 && s.buffer != nil {
		smallReassemblies.Put(s.buffer)
	}
	s.buffer = nil
}
~~~

## 测试里的下界为什么是 13

[internal/streams/abort_test.go · L50–68](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/abort_test.go#L50-L68)

~~~go
func TestConcurrentBufferBudget(t *testing.T) {
	m := NewManager(Config{MaxBufferedBytes: 64})
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			for range 1000 {
				if m.reserveBuffer(13) {
					if n := m.BufferedBytes(); n > 64 || n < 13 {
						t.Errorf("buffered %d", n)
					}
					m.releaseBuffer(13)
				}
			}
		})
	}
	wg.Wait()
	if m.BufferedBytes() != 0 {
		t.Fatal("buffer credit leaked")
	}
~~~

16 个 goroutine 各尝试 1000 次。某一轮预留成功后，本协程在读取总量时还持有自己的 13 字节，其他协程即使全部归还，读数也不能低于 13。等到 `wg.Wait` 返回，所有成功预留都应已归还，总数必须归零。这三个检查分别约束越界、提前释放和泄漏。

## 竞态检测能证明哪些事

先运行本页用例，观察总额度能否抵住并发预留。再在支持 Go race detector 的平台执行下列命令。

~~~sh
go test -race -count=1 -run '^TestConcurrentBufferBudget$' ./internal/streams
~~~

竞态检测只覆盖实际执行到的路径。它不能证明额度算术正确，也不能保证归还缓冲后不存在逻辑上的悬空引用。内存优化前先写所有权测试，再单独测量正常构建的延迟和分配量。

## 16 个并发调用如何守住 64 字节上限 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestConcurrentBufferBudget`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/abort_test.go#L50)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestConcurrentBufferBudget$' ./internal/streams
~~~

到这里，已经能从包号、流偏移、读取位置和共享预算解释一个字节何时到达应用。下一部分保持这些传输层条件不变，看看[HTTP/2 与 HTTP/3](../http3/comparison)如何把请求和响应映射到不同的有序字节序列。

**核对依据**　[server/packet_loop.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go#L23) · [client/client.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/client.go#L241) · [internal/streams/streams.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go) · [internal/udpio/receive_buffer.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/receive_buffer.go)
