# LQUIC 与 quic-go 的本机性能对照

[发送节奏](./pacing)影响的是单条路径发包的时刻。整套协议栈对照还包含客户端发起请求、服务端回显和内容校验。要读懂请求率，得先看整个计量区间。

对照对象是快照中 benchmarks 独立 Go 模块固定的 quic-go v0.66.0。下表摘取[仓库已有记录](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/docs/performance_results.md)。记录标注测量源码摘要为 2fcd6981c073，本页没有重新跑整套对照，也不把该摘要当成课程提交号。

## 为什么要分开看 1 KiB 与 64 KiB

Apple M2、macOS arm64、Go 1.27.5、本机 IPv4 回环。客户端与服务端分进程，每端 GOMAXPROCS 为 4。HTTP/3 回显 16 并发，每场景 10 对，预热 10 秒、计量 60 秒，轮内顺序随机。

| 消息大小 | LQUIC 请求/秒 | quic-go 请求/秒 | 配对比及记录中的 95% 区间 |
| --- | ---: | ---: | --- |
| 1 KiB | 43,544 | 44,460 | 0.977 [0.972, 0.982] |
| 64 KiB | 4,703 | 1,889 | 2.488 [2.483, 2.505] |

两列请求率是各自中位数。配对比先在每一对中相除，再汇总，通常不同于两列中位数直接相除。第一行 LQUIC 较低，第二行更高。两行只描述该记录中的闭环请求率，不说明相同外部到达速率下的 P99、耗电或公网吞吐。

<EngineeringFigure kind="compare" />

## 先把计量单位还原成一次请求

两种负载的请求数相差很大。以 LQUIC 一侧的记录估算，若只数成功请求的上传正文，1 KiB 组约为 `43544 / 1024 ≈ 42.5 MiB/s`，64 KiB 组约为 `4703 / 16 ≈ 293.9 MiB/s`。一次请求中有一部分开销与正文长度无关，大消息还会让分帧、包保护、内存复制和流量控制的成本更明显。只凭这两个数字无法确定其中哪一项主导了差距。

从一个工人的 POST 调用读起。下面用 `first` 保存的时间点位于 `RoundTrip` 返回之后，此时通常拿到了最终响应头。它与读完整个响应是两个不同的事件。

[benchmarks/main.go · L151–168](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/benchmarks/main.go#L151-L168)

~~~go
	res, e := client.RoundTrip(req)
	*first = time.Now()
	if e != nil {
		return e
	}
	defer res.Body.Close()
	if index < slow {
		time.Sleep(delay)
	}
	got, e := io.ReadAll(res.Body)
	if e != nil {
		return e
	}
	if res.StatusCode != 200 || res.ProtoMajor != 3 || !bytes.Equal(got, payload) || res.TLS == nil || len(res.TLS.VerifiedChains) == 0 || res.TLS.NegotiatedProtocol != "h3" || res.Header.Get("X-Shared") != "comparison" || trailers && res.Trailer.Get("X-End") != "yes" {
		return fmt.Errorf("invalid response %v, %d bytes, %v, trailer %q", res.StatusCode, len(got), res.Header, res.Trailer.Get("X-End"))
	}
	return nil
}
~~~

请求必须读完并通过内容、状态、协议、TLS 和字段检查才成功。在按请求数计算速率时，客户端读取、分配和逐字节比对也在工作量里。前面估出的 MiB/s 只统计一个方向的业务字节，未加回显正文、帧头、ACK、重传或 UDP/IP 开销。

### 为什么不能由吞吐量推出同载 P99？

假设只有一名工人，服务 10 ms 后才允许发下一条。闭环负载下，服务时间变为 40 ms，下一次发起自然也后移。若外部需求固定为每 10 ms 到来一条，第二条请求在第 10 ms 就已经到期，到第 40 ms 开始处理时已经等了 30 ms。

[benchmarks/internal/load/load.go · L146–161](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/benchmarks/internal/load/load.go#L146-L161)

~~~go
var s Sample
if rate > 0 {
	s.Planned = int64(i) * int64(time.Second) / int64(rate)
	due := start.Add(time.Duration(s.Planned))
	for remaining := time.Until(due); remaining > 0; remaining = time.Until(due) {
		timer.Reset(remaining)
		<-timer.C
	}
}
s.Start = time.Since(start).Nanoseconds()
if timed && time.Duration(s.Start) >= duration {
	break
}
if rate == 0 {
	s.Planned = s.Start
}
~~~

固定速率时 `Planned` 由序号和速率决定，来晚了也不会把原计划改成现在。默认闭环时 `rate == 0`，代码将 `Planned` 直接设成实际起点。继续跟到请求完成处。

[benchmarks/internal/load/load.go · L162–173](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/benchmarks/internal/load/load.go#L162-L173)

~~~go
var first time.Time
if err := do(j, &first); err != nil {
	panic(fmt.Errorf("request %d: %w", i, err))
}
if !record {
	continue
}
s.End = time.Since(start).Nanoseconds()
if !first.IsZero() {
	s.First = first.Sub(start).Nanoseconds()
}
stats[j].add(s, i, n)
~~~

回到单工人例子，第二条若到第 80 ms 才校验完成，从实际开始到完成是 40 ms，从计划到完成却是 70 ms。后者把等待也保留下来。要评估同样外部压力下的体验，应对两端使用相同的 `--rate`，分别观察排队、响应头和完成延迟，不能把两种负载的延迟混成一列。

### 亲手算一组配对比

下面是教学数字，和前表的仓库记录分开。三轮中 L 的请求率分别为 80、110、200，Q 为 100、200、120。逐轮比值为 0.80、0.55、约 1.67，中位数为 0.80。而两列中位数之商是 `110 / 120 ≈ 0.92`，分子分母来自不同轮次。配对的意义在于尽量让同一时段的机器状态同时影响一对结果。仓库按配对轮次重采样，同一轮里的大量请求不能当作同样数量的独立对照轮次。

## 用独立进程复测两种请求大小

从练习目录运行下列独立实验，先阅读 benchmarks/README.md 对运行时间和依赖的说明。它会启动本地负载，使用新的输出目录。相同配置不保证得到相同数值。

~~~sh
dest=$(mktemp -d)
python3 benchmarks/compare.py "$dest/run" --split --procs 4 --cases rpc h3 --warm-seconds 10 --seconds 60 --histograms
~~~

默认配置对照与 --match 对照回答不同问题。后者统一一部分可配置参数，仍然不能消除所有内核与算法差异。比较 XQUIC 互操作测试时另列成功率，不能拿一次成功握手推断吞吐排名。

## 怎样缩小差异的来源

- 同样使用 `--split`，分别增加 `--fixed-client L`、`--fixed-server L` 做两组实验，每次换新目录。前者固定客户端观察服务端切换，后者固定服务端观察客户端切换。若排序改变，接着排查对应端的 CPU、分配和连接参数。
- 另开 `--match` 组，使用 QUIC v1、1,200 字节包长上限、1 MiB 流窗口、16 MiB 连接窗口与静态 QPACK。一次改变多项设置，即使差距缩小也不能单独归功于包长。
- 保存 `environment.json` 和 `trials.jsonl`，核对源码摘要、实测参数、轮内顺序和失败记录。分进程隔离了两端 Go 运行时，物理 CPU 仍由同一台机器调度。两端各自峰值 RSS 之和也不等同于同一时刻的合计驻留量。

回环测量没有主动施加网络故障。若要比较传输在丢失和乱序下能否恢复，先用[可重复的中继故障计划](./weak)确保每一轮真正触发了相同类型的事件。

**核对依据**　[benchmarks/README.md](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/benchmarks/README.md) · [benchmarks/go.mod](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/benchmarks/go.mod) · [benchmarks/compare.py](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/benchmarks/compare.py) · [docs/performance_results.md](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/docs/performance_results.md)
