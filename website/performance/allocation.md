# 用 benchmem 追踪包保护的内存分配

[批量发送](./offloads)把多份 UDP 载荷复制到连续缓冲，单个 QUIC 包在进入批次前也已完成保护。要定位分配，先把包保护这一段单独拿出来。

一个 1200 字节包要分配多少内存？先明确计时范围。以下基准构造密钥、22 字节头和 1162 字节载荷，循环里执行 Seal。每次报告的 1200 字节是基准作者设置的计量单位。

~~~sh
go test -run '^$' -bench '^BenchmarkProtect1200$' -benchtime=1s -benchmem -count=3 ./internal/packetprotection
~~~

## 先给 1200 字节记一笔账

[internal/packetprotection/protection_test.go · L89–103](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection_test.go#L89-L103)

~~~go
func BenchmarkProtect1200(b *testing.B) {
	k, _, err := InitialSecrets([]byte("12345678"))
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 1162)
	header := make([]byte, 22)
	b.SetBytes(1200)
	b.ReportAllocs()
	for b.Loop() {
		if _, err = k.Seal(1, header, payload); err != nil {
			b.Fatal(err)
		}
	}
}
~~~

[Go 的 B.Loop](https://pkg.go.dev/testing#B.Loop) 会在首次进入循环时重置计时器。密钥派生和两块输入切片的准备都在循环前。循环里头部作为认证关联数据传入，真正要加密的是 1162 字节载荷。按这里的 16 字节认证标签算，返回密文和标签共 1178 字节，加上 22 字节头才是 1200。`SetBytes` 用最后这个数字折算速率。基准没有把头拼接回去，也没有做头部保护、收发或 ACK 处理。

[internal/packetprotection/protection.go · L195–210](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection.go#L195-L210)

~~~go
func (k *Keys) Seal(packetNumber uint64, aad, payload []byte) ([]byte, error) {
	return k.SealOnPath(0, packetNumber, aad, payload)
}

func (k *Keys) SealOnPath(pathID uint32, packetNumber uint64, aad, payload []byte) ([]byte, error) {
	return k.SealOnPathInto(nil, pathID, packetNumber, aad, payload)
}

// SealOnPathInto appends the result to dst using the AEAD overlap rules.
func (k *Keys) SealOnPathInto(dst []byte, pathID uint32, packetNumber uint64, aad, payload []byte) ([]byte, error) {
	if k == nil || k.aead == nil || packetNumber >= uint64(1)<<62 {
		return nil, errInvalidPacket
	}
	nonce := k.pathNonce(pathID, packetNumber)
	return k.aead.Seal(dst, nonce, payload, aad), nil
}
~~~

跟到最后一层看 [AEAD.Seal](https://pkg.go.dev/crypto/cipher#AEAD) 收到的第一个实参。调用 `Seal` 会经 `SealOnPath` 把 `nil` 作为目标传入，无法复用调用方预留的空间。这个事实能说明输出需要存储空间，仍然不能靠数源码里的 `make` 推出堆分配次数。

<EngineeringFigure kind="allocation" />

## 怎样解读每次分配 1296 字节

在课程快照、Apple M2、darwin/arm64、Go 1.27.5 上，本次三轮依次为 352.1、353.8、351.5 ns/op，均为 1296 B/op、2 allocs/op。它们只描述这段 Seal 微基准，不能外推到握手或端到端吞吐。固定包号只用于重复计算的基准，实际连接严禁在同一空间重复使用包号。

按示例数值计算，若一秒执行 10 万次相同操作，分配流量约 129.6 MB/s。这个乘积不等于进程每秒必须新增同样多的常驻内存。短命对象会被回收，缓存池和长期引用也会改变驻留量。

## 看实际连接如何提供输出空间

[internal/transport/connection.go · L1701–1710](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1701-L1710)

~~~go
var packet []byte
if c.scheduler != nil && size <= packetCapacity {
	packet = packetBuffers.Get().(*[packetCapacity]byte)[:len(hb)]
} else if c.scheduler != nil && size <= largePayload {
	packet = largePackets.Get().(*[largePayload]byte)[:len(hb)]
} else {
	packet = make([]byte, len(hb), size)
}
copy(packet, hb)
pnOff := len(packet)
~~~

有调度器且大小合适时，代码从相应的池取块，其他情况按包大小预留容量。此时切片长度只覆盖已有的头部字节。再看包号写入后的调用点。

[internal/transport/connection.go · L1715–1725](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1715-L1725)

~~~go
for i := pnLen - 1; i >= 0; i-- {
	packet = append(packet, byte(pn>>uint(8*i)))
}
packet, err = c.keysWrite[level].SealOnPathInto(packet, pathID, pn, packet, plain)
if err != nil {
	return err
}

if err = c.keysWrite[level].ProtectHeader(packet, pnOff, h.Form == wire.LongHeader); err != nil {
	return err
}
~~~

同一个 `packet` 出现了两次。第一个位置表示往已有包头后追加结果，另一个位置提供要认证的头部字节。密文写在头后，随后才对头部做保护。拿微基准的 2 allocs/op 直接乘真实连接的包速率，会忽略目标缓冲的差异。

要给这两次分配找证据，可以另开一轮内存采样。下面让分析器更密集地记录分配，**不要把这轮耗时与正常基准混排**。

~~~sh
out=$(mktemp -d)
go test -run '^$' -bench '^BenchmarkProtect1200$' -benchtime=10000x \
  -memprofile="$out/mem.out" -memprofilerate=1 -o "$out/protection.test" ./internal/packetprotection
go tool pprof -top -alloc_objects "$out/protection.test" "$out/mem.out"
go tool pprof -top -alloc_space "$out/protection.test" "$out/mem.out"
~~~

第一份按对象数排，第二份按累计分配字节排。小而频繁的对象可能在第一份靠前，大缓冲可能在第二份靠前。先沿调用链确认样本来自基准循环，进程启动、测试准备也会出现在剖析里。

## 另一类分配来自接收端的稀疏重组

先定位分配来源，再尝试复用目标缓冲或减少中间对象。改变 API 后检查写入范围、旧引用和错误分支。重做同一组基准，同时观察 CPU、峰值驻留和尾延迟。下方流重组测试展示另一种策略：减少根本无需创建的稀疏块，避免为偏移中间的空洞预分配。

[internal/streams/reassembly_test.go · L117–132](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L117-L132)

~~~go
func TestReassemblyHugeGapAllocatesOneBlock(t *testing.T) {
	const size = 1<<62 - 1
	m := NewManager(Config{ReceiveMaxData: size, ReceiveMaxStreamData: size, MaxBufferedBytes: 3, MaxStreamBufferedBytes: 3})
	s, _ := m.Open(2, true, false)
	if err := s.Receive(size-1, []byte("x"), true); err != nil {
		t.Fatal(err)
	}
	if len(s.buffer) != 1 || m.BufferedBytes() != 1 {
		t.Fatal(len(s.buffer), m.BufferedBytes())
	}
	if err := s.Receive(0, []byte("abc"), false); !errors.Is(err, ErrBufferLimit) {
		t.Fatal(err)
	}
	if len(s.buffer) != 1 || m.BufferedBytes() != 1 {
		t.Fatal("buffer changed on rejection")
	}
~~~

这里有意让协议可接收的偏移很大，缓存预算却只有 3 字节。远端只给最后一个字节，测试要求有且只有一个块、记账为 1 字节。再放开头的 3 字节会超预算，拒绝后仍须保持原状态。块本身还有元数据和未使用空间，记账的 1 字节并不代表整个堆上只占了 1 字节。

## 核对稀疏重组的分配边界 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestReassemblyHugeGapAllocatesOneBlock`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly_test.go#L117)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestReassemblyHugeGapAllocatesOneBlock$' ./internal/streams
~~~

从池中拿一块空间能减少临时分配。若还有探测包引用着旧内容，这块空间究竟何时能还？用[切片所有权实验](./copy)检验一次复用是否安全。

**核对依据**　[internal/packetprotection/protection_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/packetprotection/protection_test.go#L89) · [internal/streams/reassembly.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly.go) · [internal/streams/streams.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/streams.go)
