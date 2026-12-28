# 丢包恢复模拟器，包号差还是时间先到？

[RTT 实验](./rtt)得到了一组时间估计。把最近 RTT 和平滑 RTT 中较大的一个交给恢复器，观察它何时会把一个缺口判成丢包。

假设同一空间已经依次发出 PN 1 到 6，PN 3 仍在途，携带需要可靠交付且尚未从别处确认的流数据。界面只判断 PN 3。时间粒度 1 ms，采用推荐初始阈值，假设允许立即发出新包 7。

<Lab mode="loss" />

## 一次只改变一个量

| 操作 | 预期 | 原因 |
| --- | --- | --- |
| 保持最大确认 5、RTT 基数 80，包龄从 89 调到 90 ms | 从等待转为判丢 | 9/8 × 80 = 90 |
| 把包龄降到 40，再将最大确认调到 6 | 仍可判丢 | 包号差达到 3 |
| 最大确认改为 2，包龄调到 300 | 这两个条件都不成立 | 缺少确认更高包号的证据 |

最后一行并不表示协议栈应该永远等下去。真实恢复器还有 PTO、地址验证和空闲超时。这里固定了一个包的状态，没有模拟网络调度、整个发送历史或拥塞窗口。

每次调整都是重新计算一个独立情景。若旧包稍后赶到，流重组器仍以偏移去重。用[重传源码](../source/retransmit)解释新包号与旧数据的关系。

## 把两个滑块接到真实变量上

在 [Go 测试回放](../source/retransmit)中，六个包发于同一时刻，先收到对 1、2、4、5 的确认。把此处最大确认设成 5，包龄设为 80，RTT 基数保持 80。先看等待状态。接下来分别把最大确认改成 6，或保持 5 并把包龄拉到 90。

[internal/recovery/recovery.go · L502–514](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L502-L514)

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
~~~

第一种操作让 `d.largestAcked-p.Number` 从 2 变为 3。第二种只让 `now.Sub(p.SentAt)` 达到 `delay`。而把最大确认调到 2 时，包号 3 在循环边界之外，哪怕把时间拉满也不会检查它。页面在参数固定的前提下单独比较两个条件，Go 回放还会随 ACK 更新 RTT 样本并实际发送新包。

## 换一组包号检查推导是否还能成立

下方仓库测试另有一个 Initial 包，并在应用数据空间同时发出 0、1 两包。100 ms 后只确认 1。包号差只有 1，初次 RTT 是 100 ms，应用数据包 0 的判丢期限应在其发送后 `100 × 9/8 = 112.5 ms`。这里以 `epoch+1s` 作为应用数据发送时刻，所以预期值还要带上这一秒。

[internal/recovery/recovery_test.go · L305–319](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L305-L319)

~~~go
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

注意两次 `probe` 的断言。第一次在另一个包号空间尝试超时，不能抢在已有的判丢期限之前触发探测。第二次在到期点，应该返回判丢的 0 号包，而且仍不发 PTO 探测。

## 验证判丢期限优先于 PTO {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestLossAlarmPreemptsPTO`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L301)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestLossAlarmPreemptsPTO$' ./internal/recovery
~~~

**核对依据**　[RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1) · [RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L492)

如果已经判丢，随后却收到了对原包的确认，会怎样影响下一次判断？去做[迟到 ACK 的对照实验](./late)。
