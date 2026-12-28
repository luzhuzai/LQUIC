# ACK Range 模拟器，合并区间与编码

[解析器](./parser)刚定位了受保护的包号字段。现在假定解密和验证已经完成，把每个成功接收的完整包号放进集合。

高亮格表示收到的 PN。每次点击设置或取消一个编号，模拟不同接收快照。按单一包号空间处理。生成无 ECN 的 ACK，ACK Delay 固定为 0，数值都小于 64，编码只需单字节。

<Lab mode="ack" />

## 从十六进制还原集合

初始帧 `02 0a 00 02 01 00 00 01 02` 有 3 个区间。先拿出类型 02、最大确认 0a、延迟 00 和附加区间数 02。下一字节 01 给出第一区间 [9,10]。余下每两字节分别是 Gap 与 ACK Range Length。

- 点击 8。包 7 和区间 [9,10] 被连到一起，得到 [7,10]、[2,4]。第一区间的编码长度变成 3。
- 再补入 5 和 6，结果只有 [2,10]。此时 ACK Range Count 为 0，First ACK Range 为 8。
- 清空再选择 0。这是合法的单包区间 [0,0]，对应 `02 00 00 00 00`。空集合本身不能发一条这样的 ACK。

取消一个已选格只是编辑实验输入。实际接收器不会用点击操作撤回已经确认过的包。查看[ACK 源码](../source/ack)了解旧区间淘汰时如何避免重复交付。

## 为什么 Gap 要减二

恢复初始示例。上段从 9 开始，下段以 7 结束，二者之间只有 8 没收到。相差 2，缺失数却为 1。协议把“至少缺一个”的事实也省掉，线上写入缺失数减一，所以 Gap 为 0。再往下，从 7 到 4 缺 5、6 两包，Gap 为 1。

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

将 `prevSmall=9` 和 `r.Largest=7` 代入。减法之前有两个容易忽略的检查。若 `prevSmall<2`，下方再也挤不下一个区间与一个缺口，直接做无符号减法还有下溢风险。若下段右端为 8，它会与上段相邻，本应先合并，所以也会报错。

## 对照同一个接收集合

清空后依次点 1、2、4、5。发送方需要收到 `[4,5] [1,2]`，编码应为 `02 05 00 01 01 00 01`。这就是[六包回放](../source/retransmit)在 80 ms 的接收状态。再点 3，两个区间合并为 `[1,5]`，编码缩短成 `02 05 00 00 04`。多收到一个包反而少写两个字节。

本页把集合排序后重新编码。下方 Go 用例走的是逐个插入、查重、淘汰的流程。对照[接收端的区间维护](../source/ack)，可以看到产生有序输入的那一步。

## 验证 ACK 区间上限与重复包处理 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestBoundedAckIntervals`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/ack_test.go#L10)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestBoundedAckIntervals$' ./internal/transport
~~~

**核对依据**　[RFC 9000 §19.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3) · [RFC 9000 §19.3.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.3.1) · [internal/wire/frames.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go)

上面把 ACK Delay 固定成了零。实际接收方如果晚一点才回 ACK，[发送端该从 RTT 里扣多少](./rtt)？
