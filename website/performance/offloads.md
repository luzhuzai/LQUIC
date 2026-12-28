# UDP GSO 分段与 GRO 接收

[Wireshark 抓包](../experiments/wireshark)显示了某个抓取位置看见的报文。想据此估算程序调用了几次发送接口，还得知道数据在哪一层被合并或切开。

发送 32 个数据报需要 32 次系统调用吗？Linux 的 UDP_SEGMENT 允许一次提交一块较大的数据和分段长度，让后续网络栈或设备完成分段。UDP_GRO 则可能在接收时将多个数据报的载荷合并返回，并通过控制消息提供分段大小。参见 [Linux udp(7)](https://man7.org/linux/man-pages/man7/udp.7.html)。

## 用 1200、1200、800 做一次切分

把三段载荷拼成 3200 字节，设置分段大小 1200，就能还原这三段。换成 1200、800、1200，直接拼接会使第二段吞掉第三段的前 400 字节。本快照的 batchSize 遇到较短尾段就终止该批次，并限制段数和总长。

<EngineeringFigure kind="offloads" />

## 先算批次，再数系统调用

UDP 分段大小只描述单个 UDP 载荷，不包含 UDP 首部。设同一目的地、同一 ECN 标记，所有分段在路径上都能独立发送，先只考虑 GSO 这一条分支。编码只带一个段长，内核无法知道中间某段应该提前结束。

[internal/udpio/socket.go · L188–205](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket.go#L188-L205)

~~~go
func batchSize(packets [][]byte) (int, int) {
	if len(packets) == 0 {
		return 0, 0
	}
	seg := len(packets[0])
	count, total := 0, 0
	for _, p := range packets {
		if count == 64 || len(p) == 0 || len(p) > seg || len(p) > 65507-total {
			break
		}
		count++
		total += len(p)
		if len(p) < seg {
			break
		}
	}
	return count, total
}
~~~

函数有两处停止位置，注意它们和 `count++` 的先后关系。零长、比首段长或超过总预算的段留给下批。短于首段的非空段则收进这批再停止。把每次返回理解成“可取的前缀”就容易手算了。

| 输入长度 | 首次得到的段数、总字节 | 剩余 |
| --- | --- | --- |
| 1200、1200、800 | 3，3200 | 无 |
| 1200、800、1200 | 2，2000 | 1200 |
| 800、1200、1200 | 1，800 | 1200、1200 |

再拿 70 个等长数据报试一次。若每个 1200 字节，`54 × 1200 = 64800`，再加一个就超过代码的 65507，总长先限制。若每个只有 1 字节，先碰到的是 64 段上限。下面的测试特意分开这两种情况。

[internal/udpio/socket_test.go · L112–129](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket_test.go#L112-L129)

~~~go
func TestBatchConstraints(t *testing.T) {
	seg := make([]byte, 1200)
	packets := make([][]byte, 70)
	for i := range packets {
		packets[i] = seg
	}
	if n, size := batchSize(packets); n != 54 || size != 64800 {
		t.Fatal(n, size)
	}
	for i := range packets {
		packets[i] = seg[:1]
	}
	if n, size := batchSize(packets); n != 64 || size != 64 {
		t.Fatal(n, size)
	}
	if n, size := batchSize([][]byte{seg, seg, seg[:1], seg}); n != 3 || size != 2401 {
		t.Fatal(n, size)
	}
~~~

## 先检查走了哪条路径

WriteBatch 先尝试平台向量发送，再检查 GSO 能力。若收到明确的不支持错误且尚未成功发送字节，会关闭相应能力并回退。部分发送需要防止重发已经成功的内容。接收端还要把来源地址和 ECN 信息正确关联到每一段。

[internal/udpio/socket.go · L141–158](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket.go#L141-L158)

~~~go
for done := 0; done < len(packets); {
	tail := packets[done:]
	if n, err := s.writeVector(tail, addr, ecn); err != nil {
		return done + n, err
	} else if n > 0 {
		done += n
		continue
	}
	if s.CanGSO() {
		count, size := batchSize(tail)
		if count > 1 {
			scratch := buffers.Get().(*[65535]byte)
			buf := scratch[:0:size]
			for _, packet := range tail[:count] {
				buf = append(buf, packet...)
			}
			n, err := s.writeMsg(buf, addr, ecn, uint16(len(tail[0])))
			buffers.Put(scratch)
~~~

先看 `writeVector` 成功时的 `continue`。即使开启了 GSO，这批数据也可能根本没执行后面的拼接。真正执行 GSO 时，用户态还得把多段载荷复制到连续的 `scratch`。所以选项打开、系统调用减少、CPU 时间下降是三个要分别验证的结果。

### 接收缓冲区太小会怎样？

[internal/udpio/socket.go · L109–117](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket.go#L109-L117)

~~~go
func (s *Socket) nextSegment(dst []byte) (int, *net.UDPAddr, uint8, error) {
	n := min(s.segment, len(s.pending))
	part := s.pending[:n]
	s.pending = s.pending[n:]
	if n > len(dst) {
		return 0, s.pendingAddr, s.pendingMark, io.ErrShortBuffer
	}
	return copy(dst, part), s.pendingAddr, s.pendingMark, nil
}
~~~

`pending` 的起点在检查目标缓冲大小之前就向前移动了。对一批 `abcdefghi`、段长 4 的数据，第一次只给 2 字节缓冲会得到 `io.ErrShortBuffer`。随后即使换成大缓冲，也只能依次取出 `efgh` 和 `i`。不要把错误解释为下一次能够重读第一段。

[internal/udpio/socket_test.go · L98–110](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket_test.go#L98-L110)

~~~go
func TestPendingSegmentsPreserveECNAndShortTail(t *testing.T) {
	s := Socket{pending: []byte("abcdefghi"), segment: 4, pendingMark: 3, pendingAddr: &net.UDPAddr{Port: 1234}}
	if _, _, _, err := s.ReadFromUDP(make([]byte, 2)); !errors.Is(err, io.ErrShortBuffer) {
		t.Fatal(err)
	}
	for _, want := range []string{"efgh", "i"} {
		buf := make([]byte, 4)
		n, addr, mark, err := s.ReadFromUDP(buf)
		if err != nil || string(buf[:n]) != want || mark != 3 || addr.Port != 1234 {
			t.Fatal(n, addr, mark, err)
		}
	}
}
~~~

这个断言还同时检查端口和标记。若只把读出的字节拼起来比对，标记丢失、短尾段关联到错误地址都可能漏检。

下方测试构造待拆分数据，验证短尾段与 ECN。不能仅凭它在 macOS 上通过就声称 Linux 内核已实际启用 GSO/GRO。要测真实收益，应在目标 Linux 主机记录能力探测、调用次数、每次批量、回退次数和完整性校验。

## 分开验证批次划分与待拆分数据报 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestPendingSegmentsPreserveECNAndShortTail`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket_test.go#L98)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestPendingSegmentsPreserveECNAndShortTail$' ./internal/udpio
~~~

另运行 `go test -count=1 -v -run '^TestBatchConstraints$' ./internal/udpio` 核对发送批次。实机对照时先保持每批的总字节和段数相同，只对调短段位置，记录落到各发送分支的数据报数。比较每百万有效载荷字节消耗的 CPU 时间，避免把单次调用成本与整个传输的成本混为一谈。

即使 GSO 减少了系统调用，拼接批次和保护每个包仍要用到内存。沿着一份 1200 字节包，下一步用 [benchmem 测分配](./allocation)，先圈出被测函数究竟做了哪些事。

**核对依据**　[internal/udpio/socket.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket.go#L137) · [internal/udpio/offload_linux.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/offload_linux.go) · [internal/udpio/socket_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket_test.go)
