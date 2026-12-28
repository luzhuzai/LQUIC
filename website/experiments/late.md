# 乱序实验，判丢的原包又被确认了

[上一节](./loss)已经能在包号差达到 3 时判丢。现在想象发送端接着收到一份确认，说明原包也送到了。这个新证据能改变接下来对另一个包的判断吗？

## 先隔离时间条件

本次用 PN 1 到 4 发起实验，且所有待判包都还没达到时间阈值。先确认 4，再确认迟到的 1，随后确认 5、6。上面一行按 LQUIC 教学快照的固定包号阈值计算。下面一行演示 Google QUICHE 单元测试主动开启的自适应策略。两行都是浏览器推演，不能据此推断某个 Chrome 版本的默认配置。

<ObservationLab mode="late" />

## 暂停在 ACK 5

PN 1 已经被判丢并补发，之后却收到对 PN 1 本身的确认。它可能是数据包延迟，也可能是确认晚到。单凭确认次序无法判断具体网络原因。发送端能确定的是，原包最终也到达了对端。

固定阈值下，`5 − 2 = 3`，PN 2 此时就会被判丢。自适应示例利用先前 ACK 4 和原包 1 的差距，把容忍阈值从 3 提到 `4 − 1 + 1 = 4`。再确认 6 时差值才达到 4。此时还可以看图中的 PN 3。因为 `6 − 3 = 3`，上排已将它判丢，下排仍把它算作在途。

这一步有代价。如果 PN 2 也只是晚到，等待可以避免一次多余发送。若 PN 2 真的丢失，恢复可能变慢。去掉本实验对时间的限制，时间阈值也可能先触发。

## 核对两边各自做了什么

先看本仓库快照的判丢循环。`d.largestAcked-p.Number >= 3` 用的是固定值。判断 PN 2 时，先前对 PN 1 的迟到确认并没有改变这个常数。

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

迟到 ACK 仍有价值。已判丢的包可能还留有辅助记录。命中这些记录时恢复器调用 `noteAck`，使迟到的确认能打断连续丢失的历史。已退出在途统计的字节不会在这里再扣一遍。

[internal/recovery/recovery.go · L390–400](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery.go#L390-L400)

~~~go
// Lost and ACK-only packets have no outstanding flight or frames.
// A late ACK for either can still break a persistent-loss interval.
kept := d.auxiliary[:0]
for _, p := range d.auxiliary {
	if contains(valid, p.Number) {
		noteAck(p)
	} else {
		kept = append(kept, p)
	}
}
d.auxiliary = kept
~~~

读 [Google QUICHE 的对照测试](https://github.com/google/quiche/blob/main/quiche/quic/core/congestion_control/general_loss_algorithm_test.cc#L312-L347)时，先找 `IncreaseReorderingThresholdUponSpuriousLoss`，再找 [SpuriousLossDetected 的实现](https://github.com/google/quiche/blob/main/quiche/quic/core/congestion_control/general_loss_algorithm.cc#L137-L160)。测试明确打开自适应选项，验证确认 5 时不会判丢 2、确认 6 时才会。也可以对照 [XQUIC 的可选调整逻辑](https://github.com/alibaba/xquic/blob/f1528a8d91fc52ed662df147c2efab4e00a4e88c/src/transport/xqc_send_ctl.c#L1254-L1286)。

## 运行 LQUIC 的迟到确认测试

在[教学快照](../basics/why#第一次运行-lquic)根目录执行下列命令。此用例检验历史记录的处理，和上方更改包号阈值的对照实验分开看。

~~~sh
go test -count=1 -v -run '^TestHistoryBoundedAndLateAckBreaksLossRun$' ./internal/recovery
~~~

[internal/recovery/recovery_test.go · L232–241](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/recovery/recovery_test.go#L232-L241)

~~~go
	const start = 2*historyLimit + 7
	for i := uint64(0); i < 4; i++ {
		send(t, c, Application, start+i, epoch.Add(15*time.Second+time.Duration(i)*time.Millisecond), NotECT)
	}
	ack(t, c, Application, start+3, start+3, epoch.Add(15*time.Second+13*time.Millisecond), nil)
	ack(t, c, Application, start+1, start+1, epoch.Add(15*time.Second+14*time.Millisecond), nil)
	if c.history.get(c.historySeq-2) != historyDelivered {
		t.Fatal("spurious loss still counts toward persistent congestion")
	}
}
~~~

这里用 `start` 避开前面的历史包。先确认第四包，再确认第二包。最后的断言检查相关历史位置是否已标记为送达。将迟到确认纳入历史、放宽以后的判丢门槛，是可以分别实现的两个决定。

[乱序阈值与误判 · RFC 9002 §6.1](https://www.rfc-editor.org/rfc/rfc9002.html#section-6.1)

若误判引起拥塞响应，影响就不止补发一个包。下一节用[拥塞窗口实验](./cwnd)观察可发送的上限怎样改变。
