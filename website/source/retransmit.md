# 丢包恢复回放：两字节 EF 的三种结局

[ACK 处理](./ack)刚把 PN 1、2、4、5 从在途集合移除。把余下的 3 和 6 分别标在字节偏移上，再决定需要恢复的内容。

发送端把 `ABCDEFGHIJKL` 分六次发到同一条流。对端已经确认了含 `GH`、`IJ` 的包，却迟迟读不到这四个字节。此时该补哪两个字节？重发时包号为什么变化？如果原包最后也送到了，应用会收到几份数据？

## 先分清两个编号

包号标识一次发送，流偏移标识字节在内容中的位置。这里把流 0 的每两字节单独装包，偏移区间含左端、不含右端。

| 包号 | 1 | 2 | **3** | 4 | 5 | 6 |
| --- | --- | --- | --- | --- | --- | --- |
| 数据 | AB | CD | **EF** | GH | IJ | KL |
| 偏移 | [0,2) | [2,4) | **[4,6)** | [6,8) | [8,10) | [10,12) |

六包同在 0 ms 发出。到 80 ms，接收端只看到 1、2、4、5。它可以对已到的包全部作 ACK，但流 0 的读取位置停在 4。缺口只说明“还没收到”。如果此刻就判丢，正常重排也会消耗带宽和拥塞窗口。

## 在同一个缺口处分三条路

首次 ACK 覆盖 `[4,5] [1,2]`，ACK Delay 为零。首个 RTT 样本为 80 ms，初始平滑值也是 80 ms。按 [RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1)，这里用包号差 3 和时间阈值 `80 × 9/8 = 90 ms`。PN 3 与 5 相差 2，包龄只有 80 ms，所以先等。

- **85 ms 先确认 PN 6**。包号差变成 3，立即判丢。即使新 RTT 样本改变时间阈值，也不影响这条结论。
- **90 ms 还没新 ACK**。时间条件刚好成立。PN 6 也已发出 90 ms，但它高于最大已确认包号 5，不能用这份 ACK 判它丢失。
- **85 ms 原包先到**。接收端补上 EF，随后收到 KL，再一次确认 1 到 6。发送端无需重发。

默认停在首次确认。点击分支跳到分歧点，再按“下一步”观察同一份数据最终交付几次。区间是接收端当前的包号记录，发送端可能还未收到对应的 ACK。

<script setup>
import RecoveryTrace from '../.vitepress/theme/RecoveryTrace.vue'
import { withBase } from 'vitepress'
</script>

<RecoveryTrace />

回放读取下方 Go 测试保存的状态。测试使用虚拟时间、测试密钥和零长度目标 CID。发送侧调用 LQUIC 装包与恢复逻辑，接收侧解密实际输出，再调用包号记录、流重组和 ACK 构造函数。测试直接递交 ACK 帧，手工控制到达时刻，跳过 UDP、TLS 协商和自动 ACK 调度。143 B 是这个夹具中六个受保护包的总长。

## 在 Go 里定位两条判丢条件

从 `detectLost` 的循环边界读起。已确认的记录已经移出，`d.sent` 里只扫描不大于 `largestAcked` 的部分。于是 80 ms 时循环看到 PN 3，却还没资格检查 PN 6。

[internal/recovery/recovery.go · L502–515](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L502-L515)

~~~go
for end < len(d.sent) && d.sent[end].Number <= d.largestAcked {
	p := d.sent[end]
	end++
	if d.largestAcked-p.Number >= 3 || now.Sub(p.SentAt) >= delay {
		lost = append(lost, p)
	} else {
		kept = append(kept, p)
		if !d.lossPending || p.SentAt.Before(d.earliestLoss) {
			d.earliestLoss = p.SentAt
			d.lossPending = true
		}
	}
}
d.consume(end, kept)
~~~

任一条件成立，记录就进入 `lost`。都不成立时，`kept` 保留这条记录，`earliestLoss` 记的是它的**发送时间**。恢复器还要加上下面算出的等待时长才能得到截止时间。

[internal/recovery/recovery.go · L477–490](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L477-L490)

~~~go
func (c *Controller) lossDelay() time.Duration {
	base := c.RTT.Latest
	if c.RTT.Smoothed > base {
		base = c.RTT.Smoothed
	}
	if base == 0 {
		base = 333 * time.Millisecond
	}
	d := addDurationSaturated(base, base/8)
	if d < c.granularity {
		d = c.granularity
	}
	return d
}
~~~

为什么取较大的 RTT？如果一次测量突然变慢，单看历史平滑值容易过早重传。如果刚好测到一次很短的 RTT，历史值又能抑制阈值骤降。这里两个值相同，取较大者后再加八分之一。到期时走[定时器分支](./timers)，收到新 ACK 则走[确认分支](./ack)。

## 为什么在途为零，EF 还没有送到

选择“先收到 ACK 6”，停在第三步。PN 6 已确认，PN 3 已判丢，两者都从在途统计退出。此时尚未构造 PN 7。回到 `handleAckLocked`，看它如何处理恢复器返回的记录。

[internal/transport/connection.go · L2625–2632](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2625-L2632)

~~~go
for _, lp := range lost {
	if lp.MTUProbe {
		continue
	}
	c.stats.LostPackets++
	c.requeueLocked(space, lp.Frames)
}
return nil
~~~

路径 MTU 探测被单独排除。普通包交给 `requeueLocked` 的参数只有包号空间和保存的帧。旧包的包头、包号和密文都没有传进去。

[internal/transport/connection.go · L1525–1536](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1525-L1536)

~~~go
func (c *Connection) requeueLocked(space int, frames []any) {
	for _, v := range frames {
		if f, ok := v.(wire.Frame); ok {
			if c.perf != nil {
				if sf, ok := f.(wire.StreamFrame); ok {
					c.perf.RetransmitQueuedBytes += uint64(len(sf.Data))
				}
			}
			c.pending = append(c.pending, queuedFrame{level: spaceLevel(space), frame: f})
		}
	}
}
~~~

这里 `pending` 增加一项，保存流 0、偏移 4、内容 EF。能否重传也取决于最初保留的帧种类。回看首次发送的筛选逻辑，DATAGRAM 和 PING 即便触发 ACK，也不会走这里的普通帧重传。

[internal/transport/connection.go · L1673–1687](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1673-L1687)

~~~go
retrans := make([]any, 0, len(frames))
for _, f := range frames {
	if f.FrameType() == 0 {
		hasPadding = true
	}
	if ackElicits(f) {
		ackEliciting = true
		switch f.(type) {
		case wire.DatagramFrame, wire.PingFrame, wire.PathResponseFrame, wire.PathChallengeFrame:
		default:
			retrans = append(retrans, f)
		}
	}
}
inFlight := ackEliciting || hasPadding
~~~

队列被刷新时仍要过滤过时信息、检查发送预算。这个例子允许立即发送。装包代码取 `ps.next`，它已从 1 走到 7。帧被重新编码，新的包号参与保护，流的偏移保持为 4。

[internal/transport/connection.go · L1574–1586](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1574-L1586)

~~~go
pn := ps.next
if c.txPlain == nil || c.mtu.confirmed > cap(c.txPlain) {
	c.txPlain = make([]byte, 0, max(packetCapacity, c.mtu.confirmed))
}
plain := c.txPlain[:0]
for _, f := range frames {
	var err error
	plain, err = f.AppendTo(plain)
	if err != nil {
		return err
	}
}
pnLen := packetNumberLen(pn, largest)
~~~

第四步时接收端的区间还缺 PN 3，应用却能读到 L。原因就在[重组器](./reassembly)的索引上。它等待的偏移 4 已在 PN 7 中到达。再递交原包，包号记录会补齐 3，应用已读的前缀不会再次交付。历史判丢计数保持为 1，不能据此声称网络永久丢弃了一个包。

## 复现回放，检查 89 和 90 ms 的边界

在含有教学提交的完整仓库中，从根目录执行。脚本在临时目录展开 `f22c3da`，加入<a :href="withBase('/testdata/trace_test.go')" download>这份测试源码</a>，用 Go 工具链运行三个子测试并逐项比对页面数据。执行后删除临时副本。

~~~sh
cd website
npm run trace
~~~

找到测试的 `timer` 分支。第一次 ACK 到达后先推进 9 ms，此时 `OnTimer` 应当没有输出，也没有判丢记录。再推进 1 ms，第二次调用才应该产生新包。这里摘自上方可下载的测试。

~~~go
time.Sleep(9 * time.Millisecond)
must(c.OnTimer(time.Now()))
if len(c.DrainDatagrams()) != 0 || c.stats.LostPackets != 0 {
	t.Fatal("unexpected output or loss at 89 ms")
}
time.Sleep(time.Millisecond)
must(c.OnTimer(time.Now()))
take(7)
~~~

单看 `take(7)` 只能证明取出了一份数据报。随后 `deliver(7)` 解除保护，检查实际包号为 7、流偏移为 4、内容为 EF。最后再递交原包 3，断言只读到一份原文。三个断言分别检查发送时机、内容和交付次数。

下面另一个用例经本机 UDP 代理制造丢失与重排，覆盖真实 I/O 和密钥更新。它不能单凭统计值区分判丢与 PTO。

## 用实际 UDP 中继交叉检查传输结果 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestUDPLossReorderingAndKeyUpdate`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/loss_integration_test.go#L21)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestUDPLossReorderingAndKeyUpdate$' .
~~~

回放中 PN 7 和迟到的 PN 3 可能都带有 EF。把视角切到接收端，逐次移动[流的读取位置](./reassembly)，就能验证应用只取到一份 EF。

**核对依据**　[internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L492) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1525) · [internal/transport/ack.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go) · [internal/transport/scheduler.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/scheduler.go) · [RFC 9000 §13.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3)
