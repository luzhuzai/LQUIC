# 丢包检测的包号阈值与时间阈值

把问题限定为一个包号空间。PN 3 仍在途，5 已被确认。恢复器已经有了较新包到达的证据，才会在这条路径上比较包号阈值和时间阈值。若连更新的包也没有得到确认，单凭发出很久不能直接套用以下判据。

## 两个条件满足其一即可

用推荐初值 3、9/8 和 1 ms 的计时粒度。最近 RTT 为 80 ms，平滑 RTT 为 72 ms。时间阈值是 `max(1, 9/8 × max(80,72)) = 90 ms`。

| 最大已确认 PN | PN 3 已发出 | 包号证据 | 时间证据 | 处理 |
| --- | --- | --- | --- | --- |
| 5 | 85 ms | 2 < 3 | 未到 | 再等 5 ms |
| 5 | 90 ms | 2 < 3 | 到达 | 判丢 |
| 6 | 40 ms | 3 ≥ 3 | 未到 | 判丢 |

各行是独立情景。“差 3”按包号距离算，不要求正好得到三次独立 ACK。若发送端跳号，这一区别尤其重要。

<CoreFigure kind="loss" />

## 为什么要预约下一次检查

首行即使之后没有新的 ACK，时间仍会推进。发送端可以记录最早候选的到期时刻，定时再判。在有更早的时间阈值事件时，不能用 PTO 把它盖过去。

判丢是推断。原包后来仍可能抵达，所以重发 STREAM 必须保留流偏移并接受去重。试试[丢包实验](../experiments/loss)，把 ACK 上界调低到 2，观察前提如何变化。

## 读懂代码里的两个边界

打开 `internal/recovery/recovery.go`。`Controller.lossDelay` 取最近一次和长期平滑值中较大的那个。路径刚变慢时，最近样本先抬高门槛。偶尔遇到一次异常短的 RTT 时，平滑值又能阻止门槛立刻下降。这是给包乱序到达留下的余量。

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

这里用 `base + base/8` 实现 9/8，且加法做饱和处理。回到首行情景，80 ms 加 10 ms 后得到 90 ms。再进入 `detectLost`。函数开头要求当前空间已有确认记录，随后只扫描未确认列表中编号不大于 `largestAcked` 的前缀。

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

- 若上界是 2，PN 3 根本不会进入循环。即使已过 200 ms，也不能据此判丢。
- 若上界是 5，PN 3 在 85 ms 时先进入 `kept`。`earliestLoss` 存的是候选包**发送时刻**。`LossTime` 再加上当前的 `lossDelay()` 得到截止时间。
- 若改为 6，差值满足 `>= 3`，直接加入 `lost`。`d.consume` 会把仍需等待的候选留在记录里，避免下轮重复判丢。

## 判丢期限与 PTO 同时存在时先处理哪个

下面的测试刻意放入一个早在零时刻就发出的 Initial 包，再于 1 秒整发送两个应用包。到 1.100 秒只确认应用包 1。它提供了 100 ms 的 RTT 样本，应用包 0 只差一个包号，需要再等 `112.5−100=12.5 ms`。

[internal/recovery/recovery_test.go · L304–319](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L304-L319)

~~~go
send(t, c, Initial, 0, epoch, NotECT)
send(t, c, Application, 0, epoch.Add(time.Second), NotECT)
send(t, c, Application, 1, epoch.Add(time.Second), NotECT)
now := epoch.Add(time.Second + 100*time.Millisecond)
ack(t, c, Application, 1, 1, now, nil)
if _, probe := c.OnLossDetectionTimeout(Initial, now); probe {
	t.Fatal("PTO took precedence over loss alarm")
}
alarm := c.LossTime(Application)
if want := epoch.Add(time.Second + 112500*time.Microsecond); !alarm.Equal(want) {
	t.Fatalf("alarm=%s want=%s", alarm, want)
}
lost, probe := c.OnLossDetectionTimeout(Application, alarm)
if probe || len(lost) != 1 || lost[0].Number != 0 {
	t.Fatal(probe, lost)
}
~~~

`OnLossDetectionTimeout` 返回两个独立结果，分别是判丢列表与是否需要探测。测试先询问 Initial 空间，要求不能发探测，再检查应用空间的绝对期限恰为 1.1125 秒。最后把模拟时钟推进到**恰好等于**期限，要求只返回 PN 0 且 `probe=false`。若把时间比较改成严格大于，即使平时调度略晚掩盖了错误，这个用例也能发现它。

## 验证定时判丢优先于 PTO

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestLossAlarmPreemptsPTO`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L301)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestLossAlarmPreemptsPTO$' ./internal/recovery
~~~

**核对依据**　[RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1) · [RFC 9002 §6.1.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1.1) · [RFC 9002 §6.1.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1.2) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L492)

---

上面所有判据都用到了更新的确认。如果缺的是最后一个包，就没有后续包帮忙提供证据。[用 PTO 恢复反馈](./pto)。
