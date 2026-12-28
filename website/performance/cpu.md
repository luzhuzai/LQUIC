# 用 pprof 分析恢复定时器的 CPU 成本

[复制实验](./copy)检查的是内容和存储期限。要知道一段代码究竟耗掉多少 CPU，先确定采样范围，再用可控的输入规模检验解释。

要回答“在途记录增加时，下一次恢复闹钟查询是否变慢”，先把建表和查询分开。BenchmarkLossAlarm 在计时循环前填入 10、100、1000、10000 条发送记录，循环只调用 LossAlarm。

~~~sh
out=$(mktemp -d)
go test -run '^$' -bench '^BenchmarkLossAlarm$' -benchtime=1s -cpuprofile="$out/cpu.out" -o "$out/recovery.test" ./internal/recovery
go tool pprof -top "$out/cpu.out"
~~~

## 预测查询曲线之前，先看输入

如果每次都扫描全部发送记录，输入从 10 增到 10000 时，单次查询要检查的记录也会增加一千倍。另一种办法是在发送和确认时保存每个包号空间的候选时间，查闹钟时只比较三个空间。成本转移到了维护这些候选值的地方。

[internal/recovery/alarm_test.go · L109–124](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/alarm_test.go#L109-L124)

~~~go
func BenchmarkLossAlarm(b *testing.B) {
	for _, n := range []int{10, 100, 1000, 10000} {
		b.Run(fmt.Sprint(n), func(b *testing.B) {
			c := New(1200, time.Millisecond)
			c.SetHandshakeConfirmed()
			now := time.Now()
			for i := 0; i < n; i++ {
				_ = c.OnPacketSent(Application, SentPacket{Number: uint64(i), SentAt: now, Bytes: 1200, InFlight: true, AckEliciting: true})
			}
			b.ReportAllocs()
			for b.Loop() {
				c.LossAlarm()
			}
		})
	}
}
~~~

四组的区别是进入 `b.Loop` 前插入多少条记录。每条记录都在应用数据空间、同一时刻发送、需要确认。循环中没有新 ACK，也没有计时器到期事件。因此它反复问同一份状态“下一次何时唤醒”，没有逐步消耗队列。

[internal/recovery/recovery.go · L642–662](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L642-L662)

~~~go
func (c *Controller) LossAlarm() (Space, time.Time) {
	var selected Space
	var deadline time.Time
	for _, loss := range []bool{true, false} {
		for i := range c.spaces {
			var t time.Time
			if loss {
				t = c.LossTime(Space(i))
			} else {
				t = c.PTODeadline(Space(i))
			}
			if !t.IsZero() && (deadline.IsZero() || t.Before(deadline)) {
				deadline, selected = t, Space(i)
			}
		}
		if !deadline.IsZero() {
			break
		}
	}
	return selected, deadline
}
~~~

外层依次找丢包检测时刻和 PTO，找到前者就停止。内层比较同类候选时间，零值表示无候选。若某空间需要在 120 ms 检查丢包，另一个空间有 100 ms 的 PTO，这段代码会优先返回 120 ms 的丢包闹钟。不能把这两个循环合成一次无条件取最小值。

[internal/recovery/recovery.go · L606–615](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L606-L615)

~~~go
func (c *Controller) LossTime(space Space) time.Time {
	d := c.state(space)
	if d == nil || !d.hasAcked {
		return time.Time{}
	}
	if !d.lossPending {
		return time.Time{}
	}
	return d.earliestLoss.Add(c.lossDelay())
}
~~~

在这组基准里没有任何 ACK，第一轮查询会在 `!d.hasAcked` 处退出。第二轮 [PTODeadline](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L689) 可以直接取 `d.latest`。由此预测，单改发送记录数，对这个查询的影响应当有限。

<EngineeringFigure kind="cpu" />

## 区分查询耗时与 pprof 的两列采样时间

本次在 Apple M2、darwin/arm64、Go 1.27.5、课程快照下，四组依次为 34.47、34.51、34.53、34.38 ns/op，每组均显示 0 allocs/op。一次采样中 LossAlarm 的 flat 为 1.17 秒、cum 为 4.54 秒。前者统计直接落在此函数的样本，后者包含它调用的函数。父子调用的 cum 不能相加。

这组数据没有显示查询成本随这些输入规模明显上升。它不能证明任意数据分布下的复杂度，更无法说明处理 10000 个包的总成本不变。构建发送历史、确认、清理和计时器唤醒都需要另测。

## 从调用点追到维护在途记录的开销

把热点细分到 PTODeadline 和 LossTime，然后使用真实负载另采一份剖析。若 CPU 很低却有高延迟，检查等待、锁竞争和调度，参考 [Go Diagnostics](https://go.dev/doc/diagnostics)。下方测试用扫描结果核对计时选择，优化后先守住正确性。

### 查得快，维护要付出多少成本？

[internal/recovery/recovery.go · L626–633](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L626-L633)

~~~go
if d.latestPN <= last && !d.latest.IsZero() {
	d.latest = time.Time{}
	for _, p := range d.sent {
		if p.AckEliciting && p.SentAt.After(d.latest) {
			d.latest, d.latestPN = p.SentAt, p.Number
		}
	}
}
~~~

消费一批发送记录时，若原先用于 PTO 的那条记录落在处理范围内，就可能要从保留的记录中重找最后一次需要确认的发送。要观察这部分成本，另做两组相同规模的 ACK 处理实验，一组让原来的最新记录留在处理范围外，另一组覆盖它。同步记录保留记录数、判丢数量与被确认的字节数，避免把更多丢包处理全算成扫描开销。

~~~sh
go tool pprof -list='LossAlarm' "$out/recovery.test" "$out/cpu.out"
~~~

[按行查看采样](https://go.dev/blog/pprof) 时，先找累计样本高的调用点，再进入子函数读对应分支。采样剖析覆盖进程运行的一段时间，可能包含基准准备过程，不能把所有样本直接除以查询次数当作 `ns/op`。

[internal/recovery/alarm_test.go · L85–90](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/alarm_test.go#L85-L90)

~~~go
if alarm.IsZero() {
	alarm, which = pto, probe
}
if space, at := c.LossAlarm(); !at.Equal(alarm) || space != which || total != c.BytesInFlight() {
	t.Fatalf("step %d got %d %v flight=%d want %d %v flight=%d", step, space, at, c.BytesInFlight(), which, alarm, total)
}
~~~

这里先按完整扫描得到的候选值决定期望结果，再同时核对实际返回的空间、到期时刻和在途量。只检查时刻会漏掉“不同空间碰巧同一时刻到期，却选错了处理对象”的错误。

## 把缓存的到期时间与完整扫描逐项对照 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestAlarmAgainstFlightScan`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/alarm_test.go#L11)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestAlarmAgainstFlightScan$' ./internal/recovery
~~~

一条连接的查询快，无法说明服务器同时接纳多少连接或请求。接下来把问题从单次查询扩大到[并发请求的准入和释放](./scale)。

**核对依据**　[internal/recovery/alarm_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/alarm_test.go) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L642)
