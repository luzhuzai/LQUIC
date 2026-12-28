# ACK Range 的区间与编码

ACK 描述某个包号空间中已经接收的包号集合。把收到的包号 2、3、4、7、9、10 排成降序闭区间，得到 [9,10]、[7,7]、[2,4]。包 7 重复到达，集合不变。

## 把闭区间编码成 ACK 帧

- Largest Acknowledged 为 10，First ACK Range 为 10 − 9 = 1。
- ACK Range Count 只数额外的区间，所以是 2。
- 9 与 7 之间缺一个 8。Gap 编码为 9 − 7 − 2 = 0。单个包 7 的 Range Length 也是 0。
- 7 与 4 之间缺 5、6。Gap 为 7 − 4 − 2 = 1，范围长度为 4 − 2 = 2。

假设 ACK Delay 为 0，不带 ECN 计数。所有值均可编码成单字节可变长整数，得到 `02 0a 00 02 01 00 00 01 02`。首个 02 是帧类型。解码时从上一区间的最小值减去 Gap 再减 2，若结果会变负就必须拒绝，不能让无符号整数回绕。

<CoreFigure kind="ack" />

## ACK 没提到一个包，能下什么结论？

可能仍在途中，也可能早已收到但接收端为了控制 ACK 大小而省略了旧区间。仅含 ACK 的包本身不会要求对端立即再回一个 ACK。两端无需无休止地互相确认。

试在[区间实验](../experiments/ack)补入 8。前两个区间合并后，最大的包号没有变，额外区间数却从 2 变为 1。

## 跟着包 8 插入一次有序区间

为什么内部保留区间，不直接保存一串 Gap？设 8 到达之前，9 与 7 之间的缺口宽度为 1。补齐后这个缺口消失，左右两个长度也要一起改。把绝对端点留在内存中，收到新包时只需查看相邻区间，直到发 ACK 时再转换成相对长度。

打开 `internal/transport/ack.go` 的 `pnSpace.record`。`ranges` 按包号从大到小排列，循环跳过所有完全位于 `pn` 上方的区间，停在可能含有它或低于它的第一个区间。

[internal/transport/ack.go · L31–45](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go#L31-L45)

~~~go
i := 0
for i < len(s.ranges) && pn < s.ranges[i].Smallest {
	i++
}
if i < len(s.ranges) && pn <= s.ranges[i].Largest {
	return false
}
if i > 0 && pn+1 == s.ranges[i-1].Smallest {
	s.ranges[i-1].Smallest = pn
	if i < len(s.ranges) && pn == s.ranges[i].Largest+1 {
		s.ranges[i-1].Smallest = s.ranges[i].Smallest
		s.ranges = slices.Delete(s.ranges, i, i+1)
	}
} else if i < len(s.ranges) && pn == s.ranges[i].Largest+1 {
	s.ranges[i].Largest = pn
~~~

拿纸盖住下半段代码，分别走两次。

1. 输入 7 时，`i=1`，第二个区间的上界也是 7。第一个 `return false` 阻止重复包改变集合。
2. 输入 8 时，`i` 仍为 1。`8+1=9` 先把左边的区间向下扩一格。再看 `8=7+1`，于是用 7 覆盖左边的下界并删除右边的单点区间。结果只剩 [7,10] 和 [2,4]。

## 再把结果写回字节

在 `internal/wire/frames.go` 的 `AckFrame.AppendTo` 中，首区间单独编码。下面从第二段开始，`prevSmall` 是已经写过的区间下界。先检查 `prevSmall < 2`，可避免在检查合法性时减法本身就溢出。

[internal/wire/frames.go · L64–79](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go#L64-L79)

~~~go
prevSmall := f.Ranges[0].Smallest
for _, r := range f.Ranges[1:] {
	if r.Smallest > r.Largest || prevSmall < 2 || r.Largest > prevSmall-2 {
		return nil, fmt.Errorf("%w: invalid ACK range ordering", ErrMalformed)
	}
	gap := prevSmall - r.Largest - 2
	dst, e = appendVar(dst, gap)
	if e != nil {
		return nil, e
	}
	dst, e = appendVar(dst, r.Largest-r.Smallest)
	if e != nil {
		return nil, e
	}
	prevSmall = r.Smallest
}
~~~

继续假设延迟为零。现在首范围长度为 3，后一段的 Gap 为 `7−4−2=1`，长度为 2，完整帧缩成 `02 0a 00 01 03 01 02`。如果补入的是 11 而非 8，首范围会增大，原来的两个缺口却都还在。

## 防止旧包重新变成新包

若只收到奇数包号，区间数会一直增长。这个快照最多保留 64 段。内存满时，单纯删除尾段会让迟到的重复包重新通过去重检查。`floor` 记录被淘汰区间最大值加一，接收路径拒绝低于它的编号，代价是太旧的首次到达也可能被忽略。

[internal/transport/ack.go · L47–51](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go#L47-L51)

~~~go
s.ranges = slices.Insert(s.ranges, i, wire.AckRange{Smallest: pn, Largest: pn})
if len(s.ranges) > maxAckRanges {
	s.floor = s.ranges[maxAckRanges].Largest + 1
	s.ranges = s.ranges[:maxAckRanges]
}
~~~

下面测试先把 `4,1,0,3,2,5` 每个插入两次，要求最终只有 [0,5]。然后连续插入 7 至 9999 的奇数，再试 1 和 7 均应返回 `false`。这两个断言分别验证当前区间内去重和淘汰后的下界保护。

## 检查重复包、区间淘汰与延迟确认

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestBoundedAckIntervals`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack_test.go#L10)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestBoundedAckIntervals$' ./internal/transport
~~~

**核对依据**　[RFC 9000 §13.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2) · [RFC 9000 §19.3.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3.1) · [RFC 9000 §19.3.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3.2) · [internal/transport/ack.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack.go)

---

上面的样本把 ACK Delay 固定为零。把它恢复成真实报告值，发送端应当扣掉多少等待时间？[由 ACK 估算 RTT](./rtt)。
