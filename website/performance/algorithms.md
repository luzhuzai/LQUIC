# NewReno、CUBIC、BBR 与 BBRv2 如何调速

[请求准入](./scale)决定同时接受多少工作。已准入的多个请求共用一条 QUIC 连接时，还得分享这条连接在所用路径上的发送机会。

同样是一条 100 Mbit/s、最小 RTT 40 ms 的路径，带宽时延积约 500,000 字节。若只有 50,000 字节在途且每个 RTT 才更新一次，粗估只能维持 10 Mbit/s。把在途量无限增大也可能只会推高队列延迟。

| 算法 | 观察重点 | 在快照中跟踪 |
| --- | --- | --- |
| NewReno | 新确认字节、丢包、恢复边界 | recovery 的窗口增长与拥塞事件 |
| CUBIC | 距离上次拥塞的时间、先前窗口峰值 | Cubic.Reduce、Increase、Pause |
| BBR | 交付速率、最小 RTT、是否受应用限制 | Bandwidth、MinRTT、PacingRate |
| BBRv2 | 在模型上引入损失与 ECN 等约束 | bbr2Model 的探测阶段和上下界 |

## 对同一个丢包事件做两种计算

假设拥塞窗口 12,000 字节，在途 9,600 字节，M 为 1,200 字节，当前事件满足减窗条件。按示例 NewReno 窗口减半得到 6,000 字节。本快照 Cubic.Reduce 取原窗口和在途量的较小者乘以 0.7，再应用 2M 下限，因而得到 6,720 字节。只看配置中写的 0.7 而把它乘以 12,000 会高估结果。

BBR 系列需要结合历史带宽、最小 RTT 和探测状态。单凭这三个输入无法推出它们下一时刻的发送速率。分别观察探测阶段与应用受限状态，再决定如何解释当前的交付速率样本。

~~~sh
go test -count=1 -v -run '^(TestCubicFastConvergencePauseAndGrowth|TestBBRDeliveryProbeAndPathReset|TestBBR2ProbeCycleAndBounds)$' ./internal/congestion
~~~

<EngineeringFigure kind="algorithms" />

## 先问能不能减，再问减到多少

假设在第 100 ms 因为丢包进入恢复期。第 110 ms 又有一批包被判丢，其中最新的相关包在第 95 ms 发出。若每次判丢都把 NewReno 窗口减半，12,000 会很快缩到 3,000，即使这些包来自同一次拥塞。实现必须记住上一次作出反应时的边界。

[internal/recovery/recovery.go · L591–603](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L591-L603)

~~~go
func (c *Controller) onCongestionEvent(sentAt, now time.Time, flight int) {
	if !c.Congestion.recoveryStart.IsZero() && !sentAt.After(c.Congestion.recoveryStart) {
		return
	}
	mss := maxInt(c.Congestion.MSS, 1200)
	c.Congestion.recoveryStart = now
	c.Congestion.SlowStartThresh = maxInt(c.Congestion.Window/2, saturatingMulInt(2, mss))
	if c.cubic != nil {
		c.Congestion.SlowStartThresh = c.cubic.Reduce(c.Congestion.Window, flight, mss)
	}
	c.Congestion.Window = c.Congestion.SlowStartThresh
	c.avoidanceAckedBytes = 0
}
~~~

比较对象是丢失包的**发送时刻**和恢复起点，不能拿 110 ms 的检测时刻去比。95 ms 在恢复边界之前，所以返回。若丢失包发于 101 ms，这一检查就会放行。下面的代码先按 NewReno 计算，再在启用 CUBIC 时替换阈值，最后才写回一次窗口。

[internal/congestion/cubic.go · L27–37](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/cubic.go#L27-L37)

~~~go
func (c *Cubic) Reduce(window, flight, mss int) int {
	c.prior = float64(window) / float64(mss)
	if c.prior < c.wMax {
		c.wMax = c.prior * (1 + cubicBeta) / 2
	} else {
		c.wMax = c.prior
	}
	c.epoch = time.Time{}
	c.fraction = 0
	return max(2*mss, int(float64(min(window, flight))*cubicBeta))
}
~~~

看清两种单位。前半段按段数记忆峰值，例子里 `prior = 12000 / 1200 = 10`。如果旧峰值更大，新参考峰值变为 `10 × (1 + 0.7) / 2 = 8.5` 段。这个数会影响下一阶段的增长曲线。返回值才是此刻的新窗口，单位为字节，仍是前面算出的 6,720。若在途量降到 2,400，按比例得到的 1,680 会被下限抬到 2,400。

## 交付变慢一定说明带宽降了吗？

假设应用每 10 ms 才给协议栈提供一次数据，每次按控制器的口径计入 1,200 字节。即使链路有富余，测到的速率也可能只有 `1200 / 0.010 = 120000 B/s`。反过来，几个 ACK 挤在一起到达，只看 ACK 之间的时间又可能把带宽估得过高。

[internal/congestion/bbr.go · L410–423](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/bbr.go#L410-L423)

~~~go
func (c *Controller) makeRateSample(p sentPacket, ack Ack) rateSample {
	if p.Bytes <= 0 || ack.AckedAt.Before(p.SentAt) {
		return rateSample{}
	}
	delivered := c.delivered - p.deliveredAtSend
	sendElapsed := p.SentAt.Sub(p.firstSentTime)
	ackElapsed := ack.AckedAt.Sub(p.deliveredTime)
	duration := maxDuration(sendElapsed, ackElapsed)
	if duration <= 0 {
		return rateSample{}
	}
	appLimited := ack.AppLimited || p.appLimited
	return rateSample{bytes: delivered, duration: duration, appLimited: appLimited, valid: delivered > 0}
}
~~~

代码用发送时保存的计数快照求交付量差值，取发送侧和确认侧两个时间跨度中较长的一个作为分母。举例说，交付 12,000 字节，两个跨度分别为 10 ms 和 2 ms，取 10 ms 得到 1.2 MB/s。若只除以后一个跨度，就会得到 6 MB/s。

[internal/congestion/bbr.go · L425–437](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/bbr.go#L425-L437)

~~~go
func (c *Controller) updateBandwidth(sample rateSample, _ time.Time) {
	rate := float64(sample.bytes) / sample.duration.Seconds()
	if rate <= 0 || math.IsInf(rate, 0) || math.IsNaN(rate) {
		return
	}
	if sample.appLimited && rate <= c.maxBandwidth {
		return
	}
	if c.v2 != nil {
		c.v2.bwHi[1] = max(c.v2.bwHi[1], rate)
		c.maxBandwidth = max(c.v2.bwHi[0], c.v2.bwHi[1])
		return
	}
~~~

受应用限制且不超过已有带宽估值的样本会被跳过。更高的样本仍有机会更新模型。可对照 [两种控制器共用的交付测试](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/controller_test.go#L47-L79)，它每轮发送并确认 1,200 字节，验证 24 轮后得到 120,000 B/s，又检查换路径后原带宽估计被清空。

### 让 BBRv2 主动探测一次

[internal/congestion/controller_test.go · L109–120](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/controller_test.go#L109-L120)

~~~go
now = now.Add(c.minRTT)
if err := c.OnPacketAcked(Ack{ID: 0, RTT: c.minRTT, AckedAt: now}); err != nil {
	t.Fatal(err)
}
if v.phase != probeUp || c.pacingGain() != 1.25 {
	t.Fatal("no up probe after refill round")
}
if err := c.OnPacketLost(9, now); err != nil {
	t.Fatal(err)
}
if v.phase != probeDown || v.inflightHi == 0 || c.Cwnd() > v.inflightHi {
	t.Fatalf("loss failed to limit flight %+v", v)
~~~

这次测试直接设定 600,000 B/s 与 10 ms，模型的带宽时延积为 6,000 字节。预先送入十个 1,200 字节包，确认第一个包后检查探测增益 1.25，随后报告第 9 号包丢失。最后检查阶段转向排空、在途上界已建立、窗口不超过该上界。

[internal/congestion/bbr2.go · L78–93](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/bbr2.go#L78-L93)

~~~go
func (c *Controller) boundedWindow(target int) int {
	v := c.v2
	if v != nil {
		if v.inflightHi > 0 {
			hi := v.inflightHi
			if c.state == ProbeRTT || (c.state == ProbeBW && v.phase == probeCruise) {
				hi -= int(headroom * float64(hi))
			}
			target = min(target, hi)
		}
		if v.inflightLo > 0 {
			target = min(target, v.inflightLo)
		}
	}
	return max(2*c.cfg.MaxDatagramSize, target)
}
~~~

读到 `boundedWindow` 就能看懂为什么断言关心上界。巡航和 ProbeRTT 阶段还会从上界预留空间，生效的另一个界限也可以进一步限制目标，最后仍要守住两个最大数据报的窗口下限。这里检查的是该快照对这一串事件的反应，不能把 1.25 当作可获得 25% 吞吐提升的承诺。

## 排除流控窗口和并发数的干扰

只调大接收窗口，若卡住的是拥塞窗口，吞吐不会按比例增加。只增加并发，若应用已经能够填满路径，主要变化可能是排队。对照时固定路径延迟、瓶颈、丢包方式、流控和包大小，同时记录公平性、重传和延迟。另做多个流竞争同一瓶颈的试验。

RFC 9438 描述 TCP CUBIC。这里列的是 LQUIC 的 Go 控制器，不保证与其他栈或内核版本逐行等价。下方 BBRv2 测试只覆盖探测循环和边界，不给出哪种控制器在真实网络中更快的结论。

## 单独观察 BBRv2 的探测阶段与界限 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestBBR2ProbeCycleAndBounds`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/controller_test.go#L83)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestBBR2ProbeCycleAndBounds$' ./internal/congestion
~~~

即使窗口允许发送，连续突发也会改变队列。下一篇固定窗口和 RTT，沿着[发送节奏控制](./pacing)算一次需要等待的毫秒数。

**核对依据**　[RFC 9002 §7](https://www.rfc-editor.org/rfc/rfc9002.html#section-7) · [RFC 9438](https://www.rfc-editor.org/rfc/rfc9438.html) · [internal/congestion/cubic.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/cubic.go) · [internal/congestion/bbr.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/bbr.go) · [internal/congestion/bbr2.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/congestion/bbr2.go)
