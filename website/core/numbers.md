# Packet Number 的截断与还原

若把一个 62 位计数器每次都完整写入包头，传输成本会持续存在。好在两端都知道最近处理到了哪里。把计数器的低位发出去，再用附近的历史记录补高位，就能减少开销。关键是让接收方有足够的信息分辨相邻两轮低位重复。

包号 PN 的完整取值范围是 0 到 2⁶²−1。发送方在同一包号空间内严格递增，可以跳号，不能重复。接收方看到的顺序则可能乱序。每一方向独立计数。

## 为什么包号 258 能只写一个字节

线上包号以 1 至 4 个字节携带低位。长度来自解除保护后的首字节低两位加 1，和 Length 使用的 QUIC 可变长整数是两套编码规则。接收方用该空间已收到的最大包号加 1 作为期望值。

假设目前最大值是 254，期望值为 255，收到低字节 02。候选值包括 2、258、514。与 255 最近的是 258，故还原为 258。随后收到低字节 ff，此时期望值为 259，最近的是 255。这就是一次乱序。

<CoreFigure kind="numbers" />

## 最大已确认包号如何影响发送宽度

发送方根据对端已经确认的最大包号决定编码宽度。若最大确认是 100，要发 240，差 140，单字节半窗口只有 128，不能安全消歧，应加宽。尚无确认时要有足够空间包含从 0 起的完整范围并保留消歧余量。接收方在半窗口边界按附录 A.3 的不等式处理，还要检查上界。

Initial、Handshake、Application Data 之间分别记账。0-RTT 与 1-RTT 共用最后一个空间。密钥更新不会重置计数。测试向量可用于观察首次包号还原，另用上面的跨界例子检查你的算法。

## 跟着 Go 代码跨过一个字节的边界

### 发送方知道对方至少收到了哪里

[发送路径](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1574-L1594) 取出待发 PN 和当前最大已确认值，交给 `packetNumberLen`。用 100 和 240 再算一次。

[internal/transport/connection.go · L2498–2513](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L2498-L2513)

~~~go
func packetNumberLen(next uint64, largestAcked int64) int {
	delta := next + 1
	if largestAcked >= 0 {
		delta = next - uint64(largestAcked)
	}
	if delta >= 1<<61 {
		return 4
	}
	need := delta * 2
	for n := 1; n < 4; n++ {
		if need < uint64(1)<<uint(8*n) {
			return n
		}
	}
	return 4
}
~~~

`delta` 为 140，`need` 为 280。n=1 时可用的 256 个取值不够，n=2 时 65536 足够。注意比较符是严格小于。差值刚好 128 时，256 仍不小于 256，函数也会选两字节。尚未收到任何 ACK 时，代码以 `next+1` 作为保守差值。

### 接收方知道自己最远收到了哪里

这次输入是从受保护包头恢复的低位，加上接收记录的 `largestReceived`。它与发送方保存的 `largestAcked` 可能不同，因为 ACK 还要走回程。

[internal/packetprotection/protection.go · L331–344](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection.go#L331-L344)

~~~go
pnNbits := uint(pnLen * 8)
expected := uint64(0)
if largestReceived >= 0 {
	expected = uint64(largestReceived) + 1
}
window := uint64(1) << pnNbits
halfWindow := window / 2
mask := window - 1
candidate := (expected & ^mask) | truncated
if candidate+halfWindow <= expected && candidate+window < 1<<62 {
	candidate += window
} else if candidate > expected+halfWindow && candidate >= window {
	candidate -= window
}
~~~

令低位宽度为一字节，`window=256`，`halfWindow=128`。掩码先把期望值的低八位清零，再拼上线上值。对比两次调用。

| 操作 | 预期值 | 先拼出的 candidate | 调整依据 | 完整 PN |
| --- | ---: | ---: | --- | ---: |
| 先收 02 | 255 | 2 | 2 + 128 ≤ 255，加 256 | 258 |
| 迟到 ff | 259 | 511 | 511 > 259 + 128，减 256 | 255 |

第二次调整不能把接收记录的最大值倒退到 255。下个包到来时，期望值仍是 259。还原出的完整 PN 参与载荷认证，只有认证成功才可以推进接收记录。

## 直接在快照里复算

在课程快照根目录新建独立练习文件 `pn_walk_test.go`，写入以下教学用例。用 `go test -v -run '^TestWalkPN$' pn_walk_test.go` 运行，只编译该示例文件。预期两行结果分别是 258、255。

~~~go
package lquic_test

import (
    "testing"

    "LQUIC/internal/packetprotection"
)

func TestWalkPN(t *testing.T) {
    largest := int64(254)
    for _, tc := range []struct{ low, want uint64 }{{2, 258}, {255, 255}} {
        got, err := packetprotection.ReconstructPacketNumber(tc.low, 1, largest)
        if err != nil || got != tc.want {
            t.Fatalf("got=%d want=%d err=%v", got, tc.want, err)
        }
        t.Logf("largest=%d low=%02x full=%d", largest, tc.low, got)
        largest = max(largest, int64(got))
    }
}
~~~

这是只演算编号的例子，假定输入都能通过认证。下面原仓库的测试则用固定密文，从最大值初始为 −1 的情形走到真正解密。

## 用 RFC 向量核对首次包号还原

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestInitialPacketVectors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/initial_vectors_test.go#L135)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
~~~

**核对依据**　[RFC 9000 §12.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.3) · [RFC 9000 §17.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-17.1) · [RFC 9000 §A.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-a.3) · [internal/packetprotection/protection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection.go)

---

还原出的 PN 只是候选值。要验证它和载荷，还缺一套读密钥。[沿 TLS 握手找出密钥何时可用](./tls)。
