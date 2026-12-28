# 拥塞窗口模拟器，推演 NewReno 的增减

[上一次实验](./late)看到误判可能让发送端多传一份数据。这次只观察发生拥塞响应后，发送方对在途字节的限制怎样变化。

每列为一个事件后的窗口。设最大数据报 M = 1200 字节，初始窗口 10 M，初始慢启动阈值视为无穷。假设发送方始终能填满窗口。纵轴随历史最大值自动缩放，以实际读数为准。

<Lab mode="cwnd" />

## 复现一条曲线

按两次整轮确认，再按拥塞事件，最后再确认一轮。窗口应为 10 → 20 → 40 → 20 → 21 M。第一次减半将阈值设为 20 M，下一轮走拥塞避免，因此增长约 1 M。

再次触发拥塞事件，模型保留半个 M 的精度。连续几次之后下限是 2 M。橙色柱表示比上一轮下降。点击重置可以从相同起点对照另一组输入。

## 模型省略了什么

按钮表示独立事件。每个拥塞事件假定前一个恢复期已结束。真实协议栈不能对同一恢复期里的每个丢包都减半。整轮翻倍或加一是对持续有数据、满足增长条件时逐 ACK 字节算法的近似。没有模拟 ECN、持续拥塞、慢启动提前退出、pacing 或接收窗口。

下方 Go 测试用于观察实际控制器接入，不能用这条离散曲线证明某个控制器的精确逐包行为。

## 把一根柱子拆成二十个 ACK

选择刚刚减半的那一步。现在窗口和慢启动阈值都是 `20 × 1200 = 24000` 字节。假设接下来的 20 个包各有 1200 字节，都是恢复开始后发出的，在途且具备增长资格。若逐包确认，为什么第 19 次后窗口还没变？

[internal/recovery/recovery.go · L552–570](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L552-L570)

~~~go
for _, p := range acked {
	if p.MTUProbe || !p.InFlight || p.Bytes <= 0 || p.AppLimited || (!c.Congestion.recoveryStart.IsZero() && !p.SentAt.After(c.Congestion.recoveryStart)) {
		continue
	}
	if c.Congestion.Window < c.Congestion.SlowStartThresh {
		c.Congestion.Window = saturatingAddInt(c.Congestion.Window, p.Bytes)
	} else if c.cubic != nil {
		cubicAcked = saturatingAddInt(cubicAcked, p.Bytes)
	} else {
		// Accumulate acknowledged bytes and add at most one MSS for
		// each congestion window acknowledged (RFC 9002 Appendix B).
		c.avoidanceAckedBytes = saturatingAddInt(c.avoidanceAckedBytes, p.Bytes)
		if c.Congestion.Window > 0 && c.avoidanceAckedBytes >= c.Congestion.Window {
			inc := c.avoidanceAckedBytes / c.Congestion.Window
			c.avoidanceAckedBytes %= c.Congestion.Window
			c.Congestion.Window = saturatingAddInt(c.Congestion.Window, saturatingMulInt(c.Congestion.MSS, inc))
		}
	}
}
~~~

沿 NewReno 路径读。当前窗口**等于**阈值，严格小于的慢启动分支不成立。第 19 个 ACK 后 `avoidanceAckedBytes=22800`，还差 1200。第 20 个使累积值达到 24000，商为 1，余数归零，窗口增长到 25200，也就是图中的 21 M。若某个包被标为 `AppLimited`，它不会贡献这次增长。

## 同一批丢包为何不能连续点击减半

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

设第一次拥塞事件在 100 ms 被处理。随后又判丢一个发送于 95 ms 的包。因为发送时间没有晚于 `recoveryStart`，函数会提前返回。再比较一次新事件，若对应数据在恢复开始后才发送，这个保护条件就不再阻止减窗。图里的连续点击假设每次都有后一种新证据。

下方测试检查四种控制器配置下的版本协商和数据互通，没有直接断言实际选中的控制器或逐包窗口值。要检查增长曲线，断点应落在上面两个函数，记录每次调用的 `Window`、`SlowStartThresh` 和 `avoidanceAckedBytes`。

## 验证不同控制器配置下的数据交换 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestVersionNegotiationAndControllers`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/transport_integration_test.go#L86)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestVersionNegotiationAndControllers$' .
~~~

**核对依据**　[RFC 9002 §7.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.2) · [RFC 9002 §7.3](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.3) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go)

拥塞窗口变大就一定能多发吗？下一节让网络预算充足，单独观察[对端授予的流控额度](./flow)。
