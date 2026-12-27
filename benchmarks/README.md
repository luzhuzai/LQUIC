# 本机 QUIC 和 HTTP/3 基准

本目录是单独的 Go 模块。L 通过 `replace github.com/luzhuzai/LQUIC => ..` 使用工作区，Q 固定到 quic-go v0.66.0。主库不依赖 quic-go。需要 Go 1.27.5、Python 3 和 macOS 或 Linux。以下命令从仓库根目录执行。每次测量使用新建目录，避免追加到旧结果。

## 快速复测

```sh
(cd benchmarks && go test ./... && go vet ./... && python3 -B -m unittest test_compare)
python3 benchmarks/compare.py /tmp/lquic-default --warm 1 --histograms
python3 benchmarks/compare.py /tmp/lquic-fixed --match --warm 1 --histograms
python3 benchmarks/compare.py /tmp/lquic-credit --cases rpc --concurrency 256 --streams 256 --count 20000 --warm 2000
python3 benchmarks/compare.py /tmp/lquic-default --summary
```

每轮每端单独启动一个进程，该进程中运行同一实现的客户端和服务端，使用 IPv4 回环。双方串行执行，顺序按种子随机交换。默认使用相同的 GOMAXPROCS，可用 `--procs` 指定。同一进程内的客户端与服务端共享 CPU、GC 和内存。测试期间避免并行运行编译、其他压测、剖析和 race。

| 场景 | 默认负载 |
|---|---|
| single、rpc | 同一条 h3 连接上 POST 并回显 1 KiB，分别 1、16 并发 |
| h3 | POST 并回显 64 KiB，16 并发 |
| smallraw、raw | 每次创建双向流，回显 1 KiB、64 KiB，16 并发 |
| up、down、duplex | 16 MiB 上传、下载、双向同时传输，按方向校验每个偏移和 EOF，双向吞吐为两端有效数据之和 |

`--size` 以字节覆盖请求体长度。请求支持 0 字节，大流使用正的 32768 字节整数倍。`--concurrency` 控制请求工人数。`--streams` 同步设置双方的双向流上限。`--match` 使用 QUIC v1、1200 字节固定包长上限、1 MiB 流窗口、16 MiB 连接窗口、静态 QPACK。对照库未通过公开接口暴露的拥塞、ECN、内核收发等实现细节仍各自保留。默认组保留 LQUIC 动态 QPACK 和路径 MTU 探测。

## 端点隔离

```sh
python3 benchmarks/compare.py /tmp/lquic-split --split --procs 4 --cases rpc h3 raw up down --warm-seconds 10 --seconds 60 --histograms
python3 benchmarks/compare.py /tmp/lquic-cross --split --procs 4 --fixed-client L --cases rpc
```

`--split` 在独立子进程启动服务端，双方各使用 `--procs` 个 Go 调度器执行单元。macOS 仍共享物理核心，未绑定 CPU。进程间管道只用于启动和计时边界，全部业务数据通过 UDP。摘要的单位 CPU 和分配量为两端合计，RSS 为两个进程独立峰值之和。保留 client、server 各项原始值。背景流支持分进程，使用接收端校验过的实际数据量。

延迟直方图为每个工作协程保存 4 份独立计数。每份有 11,776 个桶，用定长目录直接定位，每 128 个桶组成一页，写入首条记录时分配 1 KiB。空页不占计数器空间。所有计数保留 uint64，桶边界、分位数取整规则和 CSV 顺序与连续数组版一致。宽分布填满所有页时，目录会带来额外开销。可在仓库根目录运行 `go -C benchmarks test ./internal/load -run Histogram -bench Histogram -benchmem` 校验合并精度与开销。

比较版本时请为两端使用同一版压测器。分页会改变客户端的堆增长和 GC 时机，跨压测器版本的 RSS 差异还包括统计结构的变化。报告保留完整的进程峰值，未扣除采样开销。

`--fixed-client L` 对比 L/L 与 L/Q，`--fixed-server L` 对比 L/L 与 Q/L。也可固定 Q 端。固定端的结果只用于定位。

## 持续测量

```sh
python3 benchmarks/compare.py /tmp/lquic-capacity --split --cases rpc --warm-seconds 10 --seconds 60 --histograms
python3 benchmarks/compare.py /tmp/lquic-rate --split --cases rpc --rate 19200 --warm-seconds 10 --seconds 60 --histograms
python3 benchmarks/compare.py /tmp/lquic-bulk --split --cases up down duplex --warm-seconds 10 --seconds 60
python3 benchmarks/compare.py /tmp/lquic-mixed --split --cases smallraw --rate 5000 --background-mbps 1000 --download --warm-seconds 10 --seconds 60 --histograms
python3 benchmarks/check.py /tmp/lquic-capacity /tmp/lquic-rate /tmp/lquic-bulk
```

默认运行 10 组成对轮次。预热和正式测量可分别使用次数或秒数。每组开始前独立完成一次握手和校验请求。`--rate` 是每秒计划请求数。固定速率下，空闲工人领取同一时间轴上的下一个到达点，忙时不跳过到达点，最后等待所有已计划的请求结束。延迟按计划发起到完整校验计算。单列开始排队、收到最终响应头和实际处理的耗时。原始流没有 HTTP 响应头。出现请求超时、数据错误、连接切换或子进程异常时立即保存失败记录并中止该次对比。失败后需要重新建立完整配对。

先对闭环并发阶梯和固定速率曲线分别测量，检查实际完成率、错误和排队趋势。示例的 19,200 仅用于演示。正式同载比较需从已验证的较低稳定容量计算 30%、60%、85%。每场景每端累计至少 10 万次成功请求。固定速率下的完成率不能当作最大吞吐。大流时长模式在同一连接依次新开流，完成当前校验后停止。

混合负载在同一连接开一个额外的流，按 32 KiB 分块定速发送并校验。默认上传，添加 `--download` 改为下载。background_mbps 是实收数据速率，单位 Mbit/s。

## 记录与判定

- `environment.json` 记录版本、模块、源码散列、机器、参数与随机种子。`trials.jsonl` 保存顺序、子进程输出、状态、CPU 和 RSS。每次运行前后在计时区间外记录系统 1、5、15 分钟平均负载，macOS 下另存电源与电量。新轮次记录开始时间、墙钟与单调时钟经过的纳秒数。二者相差超过 1 秒时保留原始数据并拒绝汇总。存在 interrupted.json 标记的历史中断目录也会被排除。每个场景独立计算逐轮 L/Q 比值，按配对轮次重采样 10,000 次。摘要延迟统一显示微秒。
- CPU 为计量区间内整个进程用户态与内核态消耗，包括压测器。请求按每次成功请求、大流按每 GiB 归一化。RSS 为整个子进程峰值字节数，包括证书、载荷、样本容器和统计工作。默认按工人使用固定大小的直方图，不随完成数保留请求对象。仅在启用 --samples 时保存每个时间戳。
- `--histograms` 输出按完成延迟上界计数的 CSV，单位微秒。`--samples` 每个请求保存四个小端 int64，分别为计划、开始、收到响应头、结束，相对该轮起点的单调纳秒，纯流第三项为 0。样本按工人分组，重建到达序列时按计划时间排序。长测前估算磁盘用量，每百万请求每端约 32 MB。
- `check.py` 只检查传入目录。v1.0.0 使用分进程配对测试。每个场景的 LQUIC/quic-go 比值使用 95% 置信区间，闭环吞吐下界必须大于 1，固定到达率的 P50 和 P99 上界必须小于 1。客户端、服务端及其合计的单位 CPU 时间比值上界必须逐项小于 1，仅对每项峰值 RSS 比值的 95% 上界四舍五入至三位小数，结果不得超过 1.010。保留原始样本和未舍入的区间。P50、P99、CPU 和吞吐按未舍入值判定。指标缺失或汇总不一致不能过线。完整的[发布验收](../docs/release-validation.md)还会检查双机等量业务的整机 CPU 忙碌率。排队回归斜率与首末四分位平均排队差均指向超过 1 ms 的增长时要求复核，这只是预警。单个目录无法证明完整容量曲线、多机资源隔离、背景大流下的 RPC 延迟或长稳验收。
- `--counters` 启用 LQUIC HTTP/3 客户端的等待和队列统计。单独运行 `(cd benchmarks && PROFILE=/tmp/lq-profile LOCKS=1 N=100000 go run . L)` 输出 CPU、分配、互斥和阻塞剖析。剖析轮次与主结果分开。
- `(cd benchmarks && go run . LQ QL)` 测 v1 交叉互通。无参数运行同时检查 v1 和 v2，以及有无尾部字段。任一组合握手或首次交换失败时退出状态非零。用 `(cd benchmarks && go test -count=1 -v -run TestCrossHTTP3 .)` 单独回归双向互通。禁止回退 v1 后按 v2 汇总。

## 容量阶梯与同载重放

先用闭环并发阶梯找出饱和区。再按从低到高的顺序指定开放到达率，示例值仅演示格式。

```sh
python3 -B benchmarks/curve.py /tmp/lquic-curve --case rpc --procs 4 --rates 30000 40000 45000 50000 55000 60000
```

每个到达率独立运行 10 对。每轮要求无错误且全部计划请求完成，实测速率至少为目标的 99.99%。发起延迟回归线的全程增量和首尾两段均值差若均超过 1 ms，标记为待核查。每端需观察到至少一个稳定点和一个更高的不稳定点，异常反转须复核。取各自最高稳定档的较小值向下取整计算三档同载速率，样本不足时按速率提前延长轮次。输出 curve.json 记录档位、缺项与未过线指标。容量仅精确到给定阶梯，需在临界区加密。发压器掉速或干扰造成的变化仍须人工排查。该脚本只检查指定负载，吞吐比仍须另查闭环结果和容量区间。

`--pilot` 将每档缩短为一对，预热 1 秒，测试 3 秒。可用 `--pilot-seconds 10` 延长诊断时长。短测和无法夹住容量的曲线均以非零状态退出，保留已有数据供排查。

## 多连接和慢消费者

```sh
python3 benchmarks/compare.py /tmp/lquic-mix32 --split --procs 2 --cases rpc --connections 32 --idle 16 --slow 2 --slow-ms 5 --concurrency 64 --warm-seconds 1 --seconds 3 --histograms
```

每条连接使用独立的 HTTP/3 Transport。所有连接先各完成一次请求，空闲连接随后不发压，仍遵循实现的空闲超时。活动连接按工人编号轮转绑定，比较公平性时使用活动连接数的整数倍工人。慢消费者收到响应头后等待指定毫秒再读取正文。记录服务端观察到的地址总数、活动连接中的最小及最大完成数和 Jain 公平性指数。指数按每条活动连接成功完成的请求数计算。慢消费者会有意降低整体公平性，需同时跑全速对照。


## 按时间验证 HTTP/3 稳定性

从项目根目录运行，输出目录须尚未创建。先验证监测程序，再运行完整阶段。压测期间保持系统唤醒，避免与吞吐、延迟测量并行。

```sh
sh benchmarks/endurance.sh /tmp/lquic-endurance-smoke --smoke
sh benchmarks/endurance.sh /tmp/lquic-endurance
```

两阶段复用同一测试二进制，各自新建一条经验证的 HTTP/3 连接。默认先运行 24 小时回显，再运行 72 小时混合请求。任一阶段失败保留日志并退出。短测各运行 60 秒，只验证程序和资源计数。每 25 毫秒发起一批 4 个并发请求，前一批完成后再发下一批。混合阶段包含短正文、约 1 KiB、约 64 KiB、双向尾部字段以及读取部分响应后的主动取消。每次完整回显都核对载荷和连接身份。

`steady.log` 和 `mixed.log` 每分钟报告已校验请求、主动取消、GC 后堆、goroutine、文件描述符、套接字、进程峰值 RSS、连接池空闲定时器及传输层是否有下次到期时间。这两个定时器指标只覆盖指定对象。关闭后核对连接池、服务端连接、传输层到期时间及套接字回收，并记录关闭后堆和 goroutine。需要人工核对资源趋势，峰值 RSS 不表示实时驻留量。墙钟与单调时间相差超过 1 秒会使阶段失败。中断后另建目录重测，不拼接时长。


## M2 分进程持续测量

```sh
sh benchmarks/local_matrix.sh /tmp/lquic-local mix memory latency cpu1 cpu3 cpu4 cpu2
```

可只传需要的组。每个场景单独落盘，独立编译，保留源码散列。每组按 10 对、每次 10 秒预热和 60 秒正式测量执行。混合负载与多连接各两个场景，64 KiB 同载三个场景，每档 CPU 并行度各四个场景。单场景约 24 分钟。latency 沿用开发机的临时参考值 1,600 请求/秒。其他平台应先做容量曲线。比较程序出错时立即退出，单纯指标未达标则继续独立场景，最终返回非零。供电切换及外部负载异常保留供审核，不自动剔除样本。

## 诊断同载延迟

在同一台机器上串行测量四种客户端与服务端组合。下面的短测试只用于定位瓶颈，不计入发布验收。

```sh
work=$(mktemp -d)
for client in L Q; do
  python3 -B benchmarks/compare.py "$work/$client" --cases rpc --split --rate 9000 --procs 2 --rounds 3 --warm-seconds 3 --seconds 10 --fixed-client "$client" --samples
done
python3 -B benchmarks/dispatch.py "$work/L" "$work/Q"
```

`endpoints` 的第一位是客户端，第二位是服务端。L 代表 LQUIC，Q 代表 quic-go。各字段为每轮统计值的中位数。时间单位是微秒。

- `dispatch` 从计划开始时间计至工作协程开始请求，`exchange` 从请求开始计至完成，`total` 包含两段时间。三个分布的同一百分位可能对应不同请求，不能直接相加。
- `tail_wait_pct` 只取总耗时达到当轮 P99 的请求，计算这些请求的调度等待总和占其总耗时之和的百分比。
- `late_slot_pct` 表示调度等待达到或超过一个请求间隔的比例。启动滞后可能与定时器、调度或仍在处理的前序请求有关。

Linux 下可以在新目录重复上述实验，为两次 `compare.py` 调用都加上 `--timerfd`。该模式仅替换发压程序的等待方式，每个工作协程使用一个单调时钟的 timerfd，所有端点保持相同的计划时刻、并发度和计时边界。分析时分开传入两组目录，`clock` 标记发压时钟。定时器的系统调用成本也包含在测量中。默认模式继续使用 Go 定时器，`check.py` 不接受 timerfd 诊断作为发布依据。

### Linux split-process RSS

The client and server each report their own peak RSS in bytes using
`getrusage(RUSAGE_SELF)`. The paired comparison uses those full peaks,
including startup and warm-up. The total is the sum of endpoint peaks.
The thresholds, pairing and confidence intervals apply to both stacks equally.

Linux can preserve a previous address space's high-water mark across exec.
The Python driver starts a small common launcher for split trials. It
starts the client as a separate process and waits for its exit. This
isolates client startup from the Python heap. Raw records keep
`launcher_tree_rss` from wait4 and `client_launch_rss` and
`server_launch_rss` from early process initialization. When procfs is
available, `client_vmhwm` and `server_vmhwm` give diagnostic peaks for
the current address spaces. A missing field means unavailable. No peak
has its startup value subtracted. Compare distributions across launcher
versions separately.
