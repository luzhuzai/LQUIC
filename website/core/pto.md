# PTO 探测与指数退避

请求最后一个包丢了，没有后续包产生 ACK。此时靠更大包号判丢无法推进。Probe Timeout 的目的，是发出能促使对端回应的包，重新获得反馈。

## 从基础间隔 241 ms 到第二次探测

沿用[RTT 例题](./rtt)。假设已确认握手，正在计算应用数据空间的 PTO，计时粒度 1 ms，max_ack_delay 为 25 ms。

~~~text
基础间隔 = 82 + max(4 × 33.5, 1) + 25 = 241 ms
连续到期后的间隔 = 482 ms、964 ms、……
~~~

从该空间最后一个在途且会引发 ACK 的包的发送时间起算。若首个探测在 241 ms 时发出，随后一直没有反馈，下一次等待 482 ms，到原点后 723 ms，不能把 482 当作相对于原点的到期时刻。

<CoreFigure kind="pto" />

## 不同空间的限制

Initial 与 Handshake 的计算不加 max_ack_delay。握手确认前不要启动 Application Data 空间的 PTO。端点还要检查地址验证、抗放大预算和更早的丢包计时事件。收到确认新包的 ACK 通常会重置退避，客户端在服务端尚未验证其地址时有例外。

超时后可以带仍需交付的信息，也可以用 PING。探测允许按规范越过拥塞窗口限制，仍计入在途字节，也必须遵守抗放大限制。PTO 本身不将原包批量移出在途列表。对比[源码中的调度器](../source/timers)和判丢分支。

## 从等待间隔走到一次触发

打开 `internal/recovery/recovery.go` 的 `Controller.PTO`。先看函数返回值的类型 `time.Duration`。它算出的是间隔，真正的截止时刻由 `PTODeadline` 再结合发送时间求出。

[internal/recovery/recovery.go · L670–685](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L670-L685)

~~~go
	if space == Application && !c.handshakeConfirmed {
		return 0
	}
	variance := multiplyDurationSaturated(c.RTT.Variance, 4)
	if variance < c.granularity {
		variance = c.granularity
	}
	pto := addDurationSaturated(c.RTT.Smoothed, variance)
	if space == Application && c.handshakeConfirmed {
		if maxAckDelay < 0 {
			maxAckDelay = c.maxAckDelay
		}
		pto = addDurationSaturated(pto, maxAckDelay)
	}
	return multiplyDurationSaturated(pto, ptoBackoff(c.ptoCount))
}
~~~

用上面的数字走一遍，`variance` 取 134 ms。相同 RTT 下，Handshake 基础间隔为 216 ms，应用数据在确认握手后为 241 ms。传入负的 `maxAckDelay` 会选用已配置的值。最后一个乘法读取连接级 `ptoCount`，所以在一个空间触发超时也会影响其他空间下一次等待多久。

多组候选时间并存时，`LossAlarm` 先查所有空间的判丢期限，没有才查 PTO。`OnLossDetectionTimeout` 还需要防止驱动循环在同一时刻遍历多个空间时重复退避。

[internal/recovery/recovery.go · L732–746](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L732-L746)

~~~go
// Loss-time alarms take precedence over PTO. Across packet number
// spaces there is a single timer and a single backoff counter.
if c.lastTimeout.Equal(now) {
	return nil, false
}
selected, deadline := c.LossAlarm()
if !c.LossTime(selected).IsZero() {
	return nil, false
}
if selected == space && !deadline.IsZero() && !now.Before(deadline) {
	c.lastTimeout = now
	c.OnPTO(space)
	return nil, true
}
return nil, false
~~~

注意 `return nil, true`。前者表示没有由这次 PTO 判丢的包，后者告诉传输层可以组织探测。仅把 `ptoCount` 加一也不会自动向网卡写数据。

## 探测为什么可能只复制半个 STREAM

到 `internal/transport/ack.go` 的 `sendPTOProbeLocked` 看发送侧。先检查该级别写密钥，默认选择 PING，再从恢复器给出的候选包中选帧。若当前能装下的流数据比上次少，就截短数据并清除 FIN。

[internal/transport/ack.go · L127–140](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go#L127-L140)

~~~go
			if sf, ok := f.(wire.StreamFrame); ok && len(sf.Data) > c.streamPayload(sf.StreamID) {
				sf.Data = sf.Data[:c.streamPayload(sf.StreamID)]
				sf.Fin = false
				f = sf
			}
			frame = f
			break
		}
	}
}
err := c.sendPacketLocked(level, []wire.Frame{frame}, level == tlsquic.LevelInitial, c.paths.active, true)
if err == nil {
	c.stats.PTOProbes++
}
~~~

例如原帧从 200 开始，有 1000 字节并带 FIN，最终大小是 1200。若这次只装 800 字节还保留 FIN，对端会误以为流在 1000 结束，余下 200 字节就会与最终大小冲突。探测可以只重复一部分字节，不能改变对应用承诺的流长度。

## 读一次跨空间超时测试

下面测试在零时刻发送 Initial，50 ms 后发 Handshake，到第 3 秒连查四次。即使先问 Handshake，也只有 Initial 返回 `probe=true`，因为它更早到期。测试只询问恢复器，未实际发送探测。此时 `PTOCount()=1`，原来两个包仍占 2400 字节。在客户端还不能确认服务端已验证其地址时，收到 Initial 的 ACK 后计数仍为 1，随后 Handshake 的 ACK 才将其清零。

## 查看不同空间共享的退避计数

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestPTOEarliestSpaceAndAddressValidation`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L189)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestPTOEarliestSpaceAndAddressValidation$' ./internal/recovery
~~~

**核对依据**　[RFC 9002 §6.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2) · [RFC 9002 §6.2.4](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.2.4) · [RFC 9002 §7.5](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.5) · [internal/transport/ack.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go) · [internal/recovery/recovery.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L665)

---

探测只复制了部分流字节，接收端靠流 ID 与偏移恢复顺序。同一个包中另一条流还需要等它吗？[区分不同流的交付顺序](./streams)。
