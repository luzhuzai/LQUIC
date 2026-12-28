# Packet 与 Frame，边界在哪里？

在[上一节的 RFC 例题](../basics/rfc)里，末尾的 01 是否表示 PING，取决于前一帧的长度位。换成可靠字节流，除了帧的边界，还要区分应用写入、QUIC 包和 UDP 数据报的边界。

程序先写 abc，又写 def。接收端读到 abcdef，却无法找回两次 Write 的分界。抓包的人说自己只看到一个数据报。这三件事能同时成立吗？

能。每一层都按自己的目的分组。STREAM 帧用流 ID 和偏移标明“这是一条流的哪段字节”，发送方可以合并连续写入。QUIC 包给一组帧统一编号并执行包保护，同一包可以装来自不同流的帧。一个 UDP 数据报可以装多个完整 QUIC 包。受保护包解开后，载荷由一个或多个帧组成。Retry 和版本协商另有格式。

<ProtocolFigure kind="packet" />

## 按字节读一遍

上图中两条流共用一个包号，所以一次丢包可能给两条流都留下缺口。为看清帧的边界，换一个只含一条流的包。下面给出**已解密的帧序列**，用十六进制书写。没有包头、包号和认证标签。

~~~text
01   0a 00 03 61 62 63   00 00
~~~

| 字节 | 解释 |
| --- | --- |
| 01 | PING，无其他字段，会触发确认 |
| 0a | STREAM 类型，带长度，省略偏移，FIN 为 0 |
| 00 03 | Stream ID 为 0，偏移默认 0，长度为 3 |
| 61 62 63 | 应用字节 abc |
| 00 00 | 两个 PADDING 帧 |

将 0a 改成 08 并去掉长度 03，STREAM 就消费本包剩余全部字节。最后两个零随之成为应用内容。解析器不能在任意位置搜索帧标志，必须按当前帧的字段走到下一个边界。

<CoreFigure kind="packets" />

## 在 LQUIC 里找回同一组字节

先从发送端推导 0a 的来源。[RFC 9000 §19.8](https://www.rfc-editor.org/rfc/rfc9000.html#section-19.8) 将 STREAM 的类型值范围划为 0x08 到 0x0f。低三位分别指示是否携带偏移、是否携带长度和发送方向是否结束。

[internal/wire/frames.go · L164–166](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go#L164-L166)

~~~go
func (f StreamFrame) FrameType() uint64 {
	return 8 | boolBit(f.Fin, 1) | boolBit(f.Length, 2) | boolBit(f.Offset != 0, 4)
}
~~~

令 `Fin=false`、`Length=true`、`Offset=0`。结果是 8 加 2，正好是十六进制 0a。接收端的 `parseStream` 反过来检查这些位。进入下面的代码前，解析器已经读完流 ID，`off` 是明文中游标的位置，`f.Offset` 却是流上的逻辑偏移。把它们写成同一个数会导致跨包重组错位。

[internal/wire/frames.go · L874–887](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go#L874-L887)

~~~go
n := len(src) - off
if f.Length {
	l, e := parseVar(src, &off)
	if e != nil {
		return nil, off, e
	}
	n, e = checkedInt(l)
	if e != nil {
		return nil, off, e
	}
	if n > len(src)-off {
		return nil, off, ErrTruncated
	}
}
~~~

代入样本。游标指向索引 3 的 03，默认剩余长度为 6。LEN 位置位后，`parseVar` 读出 3 并把游标推进到 4。只取 3 字节，下一帧从索引 7 开始。若把 03 改成 06，后面实际只剩 5 字节，分支会返回 `ErrTruncated`。若用 08 且删掉 03，则不进入这一分支，剩余五字节全部交给流。

## 让解析器处理刚才的输入

在[课程快照](../basics/why#第一次运行-lquic)根目录新建练习文件 `frame_walk_test.go`。这是给本节编写的独立用例。先猜 `len(frames)` 等于 3 还是 4，再运行 `go test -v -run '^TestWalkFrames$' frame_walk_test.go`。

~~~go
package lquic_test

import (
    "errors"
    "testing"

    "LQUIC/internal/wire"
)

func TestWalkFrames(t *testing.T) {
    src := []byte{1, 0x0a, 0, 3, 'a', 'b', 'c', 0, 0}
    frames, err := wire.ParseFrames(src)
    if err != nil || len(frames) != 3 {
        t.Fatal(frames, err)
    }
    stream := frames[1].(wire.StreamFrame)
    padding := frames[2].(wire.PaddingFrame)
    if string(stream.Data) != "abc" || padding.Length != 2 {
        t.Fatal(stream, padding)
    }
    t.Logf("frames=%d data=%q padding=%d", len(frames), stream.Data, padding.Length)
    src[3] = 6
    if _, err := wire.ParseFrames(src); !errors.Is(err, wire.ErrTruncated) {
        t.Fatal("expected truncated STREAM", err)
    }
}
~~~

线上有四个帧，返回切片却只有三个元素。原因在 `parseFrames` 的 `typ == 0` 分支。它把连续的零合并为一个 `PaddingFrame{Length: 2}`，避免为填充的每个字节各建一个对象。改动长度后的第二次调用用 `errors.Is` 识别包装过的截断错误。

## 丢失的是包，需要恢复的是信息

假设包含 abc 的包 42 中的这段流数据尚未被确认。判丢后，发送端可以把相同流区间与新内容组合进包 55。之前的 PING 和填充无需原样复制。ACK 按包号确认，应用按流偏移读取。

客户端发送的每个含 Initial 的 UDP 数据报都必须至少有 1,200 字节的 UDP 载荷，可用填充或合并满足。普通 1-RTT 应用包无需为了三个字节固定填到 1,200。去[解析器](../experiments/parser)对照两种边界。

## 用 DATAGRAM 和 PING 验证帧边界

先预测 `31 01 61 01` 末尾的 01 会不会成为 PING。DATAGRAM 的长度位与 STREAM 不同，0x31 带显式长度，0x30 不带。这里长度 1 已经被 61 用完，最后的 01 必须单独解析。把首字节改成 30 后，01、61、01 整体就是消息内容。

[internal/wire/extension_frames_test.go · L33–39](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/extension_frames_test.go#L33-L39)

~~~go
frames, err := ParseFrames([]byte{0x31, 1, 'a', 1})
if err != nil || len(frames) != 2 || frames[1].FrameType() != 1 {
	t.Fatal("DATAGRAM swallowed following PING")
}
if _, err := ParseFrames([]byte{0x31, 2, 'a'}); !errors.Is(err, ErrTruncated) {
	t.Fatal(err)
}
~~~

下面的测试验证 DATAGRAM 后面的 PING 没有被吞掉，并检查截断错误。它和上面的 STREAM 例子共用“确定本帧结束位置，再交给下一帧”的解析原则，测试本身没有执行 STREAM 分支。继续读[接收路径](../source/parse)，看明文在什么时刻才可以送入帧解析器。

## 运行 DATAGRAM 帧边界测试

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestRFC9221DatagramWireVectors`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/extension_frames_test.go#L9)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestRFC9221DatagramWireVectors$' ./internal/wire
~~~

**核对依据**　[RFC 9000 §14.1](https://www.rfc-editor.org/rfc/rfc9000.html#section-14.1) · 　[RFC 9000 §12.2](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.2) · [RFC 9000 §12.4](https://www.rfc-editor.org/rfc/rfc9000.html#section-12.4) · [RFC 9000 §13.3](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.3) · [internal/wire/frames.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go)

---

刚才 03 一眼就能读出长度。换成 44 9e，解析器凭什么决定要连续读两个字节？[如何读变长整数](./varint)。
