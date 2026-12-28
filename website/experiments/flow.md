# 流量控制模拟器，哪一层先用完额度？

上一节的[拥塞窗口](./cwnd)限制在途字节。这次把问题换成接收端同意再接收多少新字节，看看为什么收到 ACK 也未必能继续写。

这里只有两条发送流。每个滑块表示一个独立的状态快照，单位为字节。A 和 B 的数值是各自已经计入流控的最高结束偏移，B 的单流额度假设一直充足。

<Lab mode="flow" />

## 分别让两项约束生效

初值中 A 自己还剩 20，连接还剩 150 − 80 − 50 = 20。先把 A 上限调到 160。结果仍是 20，因为连接额度没有增加。再把连接上限调到 300，A 可以新增 80。

接着把 A 的最高偏移升到 100，再把单流上限设为 100。即使连接尚有空间，A 也不能再前进。对端要提高 MAX_STREAM_DATA 才能解除这项限制。

## 观察不到的部分

假设 A 只收到 [60,80) 就留下缺口，补发 [0,60) 不再增加最高结束偏移。因此实际缓存字节数变化时，图中的流控用量可能不变。滑块可以向左移是为了对照假设，协议中已经授予的上限不能靠发送一个更小的 MAX_DATA 收回。实际可立即发送的数据量还受拥塞窗口与路径限制。

## 从剩余额度算到一次短写

保持初值，A 从偏移 80 再请求 32 字节。图中剩余 20，因此本次只能预留 20。切到 Go 的 `Sender.Reserve`，把两条流合计的 `used=130` 代入。

[internal/flowcontrol/flowcontrol.go · L251–263](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol.go#L251-L263)

~~~go
func (s *Sender) Reserve(id, offset, length uint64) (uint64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.streams[id] != offset {
		return 0, ErrOffset
	}
	n := min(length, s.streamLimitLocked(id)-offset, s.maxData-s.used)
	if n > 0 {
		s.used += n
		s.streams[id] = offset + n
	}
	return n, nil
}
~~~

这次 `n=min(32,100−80,150−130)=20`。返回后流 A 的新偏移是 100，连接用量是 150。若调用方把全部 32 字节重新从 80 送进预留函数，就会命中 `ErrOffset`。正确处理是保留剩下的 12 字节，等待两层额度都允许，再从 100 继续写。已经接纳的旧数据重传走[帧重排路径](../source/retransmit)，不再从旧偏移申请新额度。

## 从接收方再验证一次

[internal/flowcontrol/flowcontrol_test.go · L8–23](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol_test.go#L8-L23)

~~~go
func TestReceiveFinalSizeHighWaterAndReclamation(t *testing.T) {
	r := NewReceiver(12, 10)
	if err := r.OnData(0, 3, 4); err != nil {
		t.Fatal(err)
	}
	if err := r.OnData(0, 0, 4); err != nil {
		t.Fatal(err)
	}
	if err := r.OnFinalSize(0, 6); !errors.Is(err, ErrFinalSize) {
		t.Fatal(err)
	}
	if err := r.CheckData(0, 9, true); err != nil || r.StreamUsed(0) != 7 {
		t.Fatal("noncommitting check changed total", err)
	}
	if err := r.OnFinalSize(0, 9); err != nil {
		t.Fatal(err)
~~~

测试把连接上限定为 12，单流上限定为 10。先收到 `[3,7)`，再收到 `[0,4)`，两次输入长度相加为 8，但最高结束偏移是 7。此时宣称最终大小为 6 会否定已见过的字节，因此失败。检查最终大小 9 合法，但 `CheckData` 只做预检，测试要求 `StreamUsed(0)` 仍为 7，直到真正提交最终大小。

## 验证最终大小和额度回收 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestReceiveFinalSizeHighWaterAndReclamation`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol_test.go#L8)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestReceiveFinalSizeHighWaterAndReclamation$' ./internal/flowcontrol
~~~

**核对依据**　[RFC 9000 §4.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.1) · [RFC 9000 §4.5](https://www.rfc-editor.org/rfc/rfc9000.html#section-4.5) · [internal/flowcontrol/flowcontrol.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/flowcontrol/flowcontrol.go)

两条流共享连接额度，但读取位置各自独立。接下来[故意打乱两条流的到达顺序](./mux)，看看谁能先读。
