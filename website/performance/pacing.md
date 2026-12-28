# 拥塞窗口还有空间，为什么仍要等

[拥塞控制器](./algorithms)允许在途 12,000 字节，当前已占 9,600 字节。下一包是 1,200 字节，窗口放得下。若此时另一批包刚刚连续发出，立即发送会进一步加重瞬时排队。LQUIC 还要决定**什么时候发**。

## 把窗口换算成每毫秒的发送预算

采用这个版本的 NewReno 或 CUBIC 路径，假设平滑 RTT 为 100 ms，大于计时器粒度。按下式计算目标节奏。

[internal/recovery/recovery.go · L865–877](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L865-L877)

~~~go
// PacingRate returns bytes per second. Window-based algorithms send at
// 1.25 cwnd per smoothed RTT (RFC 9002 §7.7).
func (c *Controller) PacingRate() float64 {
	if c.bbr == nil {
		return 1.25 * float64(c.Congestion.Window) / max(c.RTT.Smoothed, c.granularity).Seconds()
	}
	return c.bbr.PacingRate()
}

// PacingReady reports whether another ack-eliciting packet can be sent now.
func (c *Controller) PacingReady(now time.Time) bool {
	return c.nextPacingTime.IsZero() || !now.Before(c.nextPacingTime)
}
~~~

`1.25 × 12000 / 0.100 = 150000 B/s`，即每毫秒补回 150 字节。若没有余量，攒够一个 1,200 字节的包要 8 ms。BBR 系列从自身模型取得速率，这里的换算不能通用。参见 [RFC 9002 §7.7](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.7)。

<EngineeringFigure kind="pacing" />

## 为什么刚开始能连续发包

令牌桶中的一个令牌代表一个可发送字节。账上有余额时允许短暂突发。若一直闲置，令牌也不会无限积累。下面的 `mss` 是此处用于预算的最大数据报大小。

[internal/recovery/pacer.go · L20–34](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/pacer.go#L20-L34)

~~~go
func (c *Controller) updatePacer(now time.Time, sent int) {
	p := &c.pacer
	mss := float64(c.Congestion.MSS)
	burst := min(10*mss, max(14720, 2*mss))
	if c.bbr != nil {
		burst = min(burst, max(2*mss, c.PacingRate()*0.001))
	}
	if p.last.IsZero() {
		p.credit, p.last = burst, now
	} else if now.After(p.last) {
		p.credit = min(burst, p.credit+now.Sub(p.last).Seconds()*p.rate)
		p.last = now
	}
	p.rate = c.PacingRate()
	p.credit -= float64(sent)
~~~

取 `mss = 1200` 且没有启用 BBR，容量为 `min(12000, max(14720, 2400)) = 12000`。首次调用先把桶填满，随后扣掉已发送的字节。之后经过一段时间，代码先按此前记录的速率补足这段时间，再读取当前速率。若 ACK 使窗口改变，这两个速率就可能不同。

动画取的是已经运行一段时间后的快照。假设刚发送后账上剩 450 字节，速率维持每毫秒 150 字节，离 1,200 字节还差 750，算出要等 5 ms。这里独立给出了余额和在途量，不能拿窗口剩余的 2,400 字节当作令牌余额。

[internal/recovery/pacer.go · L35–43](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/pacer.go#L35-L43)

~~~go
c.nextPacingTime = time.Time{}
if p.credit < mss && p.rate > 0 {
	ns := math.Ceil((mss - p.credit) / p.rate * float64(time.Second))
	delay := time.Duration(math.MaxInt64)
	if ns < float64(math.MaxInt64) {
		delay = time.Duration(ns)
	}
	c.nextPacingTime = p.last.Add(delay)
}
~~~

实现向上取整到纳秒保存截止时间，避免截断以后过早放行。上面的 `PacingReady` 在截止时间相等时放行。图里逐毫秒增加的是按速率推算的可用量，程序保存一个截止时间，无需每毫秒唤醒更新一次。

## 把两个条件带回实际发送点

[internal/transport/connection.go · L1687–1697](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1687-L1697)

~~~go
inFlight := ackEliciting || hasPadding

if !probe && inFlight && !cc.CanSend(size) {
	return errCongestionBlocked
}
if !probe && ackEliciting && !cc.PacingReady(time.Now()) {
	if t := cc.NextSendTime(); c.pacingDue.IsZero() || t.Before(c.pacingDue) {
		c.pacingDue = t
	}
	return errPacingBlocked
}
~~~

普通 STREAM 包要先过 `CanSend`，再过 `PacingReady`。前者失败需要关注在途字节和窗口，后者失败则记下较早的 `pacingDue`。等到 5 ms 后，若窗口因丢包缩小，先前算出的时刻也不能替代新的窗口检查。探测包有专门的豁免条件，不能把这段流程套到所有包上。

## 用可控时钟核对边界

[internal/recovery/recovery_test.go · L243–258](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L243-L258)

~~~go
func TestPacingAndECNProbeBudget(t *testing.T) {
	for _, name := range []string{"newreno", "cubic", "bbr", "bbr2"} {
		t.Run(name, func(t *testing.T) {
			c := controller(t, name)
			for i := 0; i < 10; i++ {
				if !c.ECNEnabled() {
					t.Fatal("ended path trial early")
				}
				send(t, c, Application, uint64(i), epoch, ECT0)
			}
			if c.ECNEnabled() {
				t.Fatal("continued to mark packets before path validation")
			}
			if c.PacingReady(epoch) || !c.PacingReady(c.NextSendTime()) || !c.NextSendTime().After(epoch) {
				t.Fatal("unbounded burst")
			}
~~~

测试对四种控制器直接注入十个同一时间的发送记录，再检查此刻不能继续发、下一次发送时间晚于此刻、恰好到时可以发。它还独立核对 ECN 标记试用的次数。测试绕过真实发送循环，所以无法由此推出所有控制器都准许一次突发十个包。动画里的 5 ms 也是单独给定的算例。

~~~sh
go test -count=1 -v -run '^TestPacingAndECNProbeBudget$' ./internal/recovery
~~~

若把程序放进压力测试，应用自己的请求间隔也会影响排队。下一篇沿着[两种协议栈的计时代码](./compare)判断，发起变慢究竟反映了网络容量，还是发压方式本身。
