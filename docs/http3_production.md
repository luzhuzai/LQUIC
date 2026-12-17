# LQUIC HTTP/3 规范与上线验收

记录日期为 2026-12-15。当前目标是通过标准 HTTP/3 对端验证共同协议行为。LQUIC 自行实现 QUIC 与 HTTP/3，TLS 1.3 握手由 Go 标准库驱动。运行不依赖 XQUIC 或 aioquic。

**当前判定为可进入受控环境验证。** 已有本机功能、互通、故障恢复和短时负载数据。尚未证明所有 RFC 条款、与 XQUIC 所有功能和性能等价，或在特定业务流量下达到生产目标。生产放量前需完成本文最后一节。

## 协议与实现

按照 [RFC 9114](https://www.rfc-editor.org/info/rfc9114/) 使用 ALPN `h3`。底层 QUIC v1、v2 都能承载同一 HTTP/3 协议。扩展标识参照 [IANA HTTP/3 注册表](https://www.iana.org/assignments/http3-parameters/http3-parameters.xhtml)。临时登记的扩展和 WebTransport 草案单独测试。

| 规范 | 当前行为 | 主要验证入口 |
| --- | --- | --- |
| [RFC 9114 §§6–8](https://www.rfc-editor.org/rfc/rfc9114.html#section-6) | 控制流、SETTINGS 首帧与唯一性、保留值、未知扩展跳过、帧位置、关键流被停止、错误码分层 | [控制流测试](../http3/control_test.go) |
| [RFC 9110](https://www.rfc-editor.org/rfc/rfc9110.html) 和 [9114 §4](https://www.rfc-editor.org/rfc/rfc9114.html#section-4) | 请求目标、Host 和伪头一致性、禁止连接专用字段、1xx、100 Continue、正文长度、HEAD、CONNECT、尾部字段。路径检查覆盖 [9114 勘误](https://www.rfc-editor.org/errata/rfc9114) | [语义测试](../http3/fields_test.go)、[全双工测试](../http3/streaming_test.go) |
| [RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html) | 动态表、反馈与取消、阻塞流、按解压后长度计费、敏感字段 N 位、低流控额度回退、[勘误 8410](https://www.rfc-editor.org/errata/eid8410) | [编解码限制](../internal/qpack/limits_test.go)、[跨两跳代理及流级隔离](../http3/qpack_limits_test.go) |
| [RFC 9218 §7.2](https://www.rfc-editor.org/rfc/rfc9218.html#section-7.2) 和 [9651 §4.2.2](https://www.rfc-editor.org/rfc/rfc9651.html#section-4.2.2) | 初始优先级和动态更新，更新可先于 HEADERS 到达，请求和推送分开寻址。结构化字典重复键取最后一个值。调度只影响尚未发出的数据 | [优先级及准入](../http3/admission_test.go)、[字段解析](../http3/priority_test.go) |
| [RFC 9114 §§4.6、5](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.6) | 推送配对、重复承诺校验、取消和超时，双端 GOAWAY、请求拒绝、排空及连接回收 | [推送](../http3/push_lifecycle_test.go)、[客户端](../http3/client_exchange_test.go)、[排空](../http3/client_shutdown_test.go) |
| [RFC 9220](https://www.rfc-editor.org/rfc/rfc9220.html)、[9221](https://www.rfc-editor.org/rfc/rfc9221.html)、[9297](https://www.rfc-editor.org/rfc/rfc9297.html) | 扩展 CONNECT、HTTP 数据报、流 ID 关联、DATAGRAM Capsule 读写。协议授权和选择承载方式由应用负责 | [CONNECT](../http3/connect_test.go)、[数据报](../http3/datagram_test.go)、[Capsule](../http3/capsule_test.go) |
| [RFC 9412](https://www.rfc-editor.org/rfc/rfc9412.html) 和 [8336 §2.3](https://www.rfc-editor.org/rfc/rfc8336.html#section-2.3) | 控制流发送和解析 ORIGIN，初始源使用 SNI 或对端 IP 加实际端口。收到 421 后移出复用池。公开快照，不自动跨源共享连接 | [源集合与 421](../http3/control_test.go) |

## 默认限制与运维

设置均应在启动或首次请求前完成。示例见 [HTTP/3 API 指南](../http3/README.md)。

| 范围 | 默认值及调整方法 |
| --- | --- |
| 服务端准入 | `MaxConcurrentRequests=0` 时使用各连接的 QUIC 流额度。正数限制跨连接请求数。未通过准入时发送 H3_REQUEST_REJECTED。WebTransport 会话内数据流、推送流各自管理 |
| 服务端超时 | `SettingsTimeout` 和 `ReadHeaderTimeout` 各 10 秒，负数关闭。普通处理器的 `ReadBodyTimeout` 与 `WriteTimeout` 默认关闭，从派发时计时，可用 `http.ResponseController` 刷新。应用还需为计算、下游调用和长会话设置取消策略 |
| 客户端 | 每个源复用连接，空闲池上限 100，空闲时间 90 秒，受底层 QUIC 空闲超时约束。`ExpectContinueTimeout` 为 1 秒，`ResponseHeaderTimeout` 默认关闭。普通请求在上传后、CONNECT 在请求头后开始等最终响应头。调用方用上下文限制完整生命周期 |
| QPACK | `DefaultQPACKConfig()` 返回每方向 4096 字节动态表、16 个阻塞流、1 MiB 字段区和 10 秒等待及写超时。字段大小含每项 32 字节开销。显式零表容量禁用动态压缩，零阻塞额度禁止阻塞。超限请求可返回 431。解码器遇到结构损坏时按错误类型重置流或关闭连接 |
| 控制和扩展 | 最多 256 个 SETTINGS 参数，已识别控制帧载荷上限 64 KiB，未知帧流式跳过。最多额外公布 128 个 HTTPS 源、每次响应最多 32 个 1xx。客户端推送需显式开启，每连接最多 32 个 ID，配对和响应头各默认等待 5 秒 |
| 数据报和隧道 | 双方需协商 QUIC DATAGRAM 和 H3_DATAGRAM。每个接收队列最多 64 条，未建立关联或队满时可丢弃。可靠 DATAGRAM Capsule 由应用按约定调用，跳过未知类型，按调用方缓冲区限制单次交付。CONNECT 默认返回 501，应用需限制目标与权限 |

`Server.Stats()` 的累计准入包含之后解析失败或处理失败的流。用业务响应码和错误计数衡量成功率。`Transport.ConnectionStats(authority)` 提供现有连接的包数、丢包、PTO、RTT、拥塞窗口等快照。使用 `errors.As` 解析 `*lquic.ConnectionCloseError`，分别记录错误空间、方向和代码。对端原因字符串不可信。日志和指标标签应避免请求正文、凭据、原始查询串和高基数标识符。

只在 `errors.Is(err, http3.ErrRequestRejected)` 时依赖协议保证的未处理语义。应用决定重试次数并重建请求体。其他网络故障需要结合幂等性判断。普通客户端等待握手，默认服务端不接收 HTTP/3 早期数据。自管端点启用 0-RTT 时，部署方需保证恢复前后 SETTINGS 兼容并执行跨节点防重放和应用授权，必要时使用 `RejectEarlyData`。

## 本轮验证数据

环境为 Apple M2、macOS arm64。回环使用真实 UDP 套接字和测试证书。所有测试对端在本机启动。以下数字来自本次工作区，复测结果会随机器、并发任务和 Go 版本变化。

| 对端或测试 | 已验证的行为和结果 |
| --- | --- |
| [固定提交的 XQUIC](https://github.com/alibaba/xquic/tree/f1528a8d91fc52ed662df147c2efab4e00a4e88c) | v1 可靠流和 H3 双向回显。另测 LQUIC 客户端的 QUIC DATAGRAM、会话恢复和早期流。5 个场景通过。使用本机已有二进制和[特定测试参数](xquic_analysis.md#独立-xquic-对端)，未证明 XQUIC 全套扩展等价 |
| [aioquic 1.9.3](../scripts/test-aioquic.py) | 共 11 个场景通过。H3 在 QUIC v1/v2 下互为客户端和服务端，4 组并发 POST 共 32 次，逐条检查 16384 字节正文、头字段和双向尾部字段。另有 4 组扩展 CONNECT 双向 HTTP Datagrams，交换 ping/pong 后以 DATA 和 FIN 收尾。其余 3 组验证 v2 流、QUIC DATAGRAM 和 Retry |
| aioquic 1.2.0 | 7 个适用场景通过。该版本缺少单独启用 HTTP Datagrams 的接口，跳过额外 4 个扩展 CONNECT 场景 |
| [Chrome 159.0.8154.59](../http3/chrome_test.go) | 强制 QUIC v1 访问回环地址，3 轮竞态测试均成功。逐条确认 ALPN 和请求路径，并检查页面加载 4 个脚本后的 DOM。每次使用独立临时浏览器目录和新生成证书的公钥。没有验证 Alt-Svc 自动发现或公网证书 |
| [丢包、乱序、重复包](../http3/loss_test.go) | 两个 QUIC 版本各 20 轮竞态测试。握手预热后每方向丢 3 个包、乱序 2 个包、复制 2 个包。4 路并发各传输 32 KiB，检查恢复、连接复用、QPACK 和尾部字段 |
| 质量检查 | Go 1.27.5 和 1.26.12 全仓竞态及 vet 通过。升级前的可达告警已复查，两个工具链的 govulncheck 均未报告漏洞。模块校验、构建、CI 配置静态检查和六目标交叉编译通过 |
| 模糊测试和覆盖率 | SETTINGS 和 QPACK 字段区分别完成 224097、603064 次短时模糊测试。按包执行 `go test -cover` 的语句覆盖率为 http3 83.2%、internal/qpack 93.8%、internal/transport 50.6%。覆盖率不表示规范符合度 |

### 单连接回环负载

[压力测试](../http3/soak_test.go)用可信证书和 `h3` 预热一条连接，16 个工作协程，每个请求携带唯一编号、1024 字节加编号前缀的三段式正文及双向尾部字段。预热请求不计入吞吐量。每次检查 TLS、连接身份、状态、字段、正文与尾部字段，末尾核对准入计数、连接数和活跃请求归零。

| Go 1.27.5 构建 | 请求量 | 失败 | 用时 | 请求/秒 | P95 | P99 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| 普通，独立复测 | 100000 | 0 | 22.02 秒 | 4541 | 4.11 ms | 4.48 ms |
| 普通，三轮范围 | 每轮 10000 | 0 | 2.24–2.27 秒 | 4398–4471 | 4.16–4.24 ms | 4.53–5.07 ms |
| 开启竞态检测 | 2048 | 0 | 3.66 秒 | 559 | 31.57 ms | 36.17 ms |

小帧写入优化将不超过 1024 字节的载荷与类型、长度合并写入。大帧合并类型和长度，单独写正文。相同工具链下只替换写入函数，交替执行两组每轮 10000 次的测试。原来的三次写入为每秒 1235 和 1218 次，合并后为 4347 和 3726 次。对照使用本栈两端，没有测量 XQUIC 吞吐。

同机还在交叉编译和安装依赖时，另一次 100000 请求测试耗时 80.71 秒，P99 为 68.06 ms，零失败。资源竞争明显影响了观测值。正式容量测试需要固定机器、CPU 配额、网络和负载分布。

## 复现

在仓库根目录运行。外部对端的构建要求和测试参数见[互操作说明](xquic_analysis.md#独立-xquic-对端)。

```sh
go mod verify
go mod tidy -diff
go build -mod=readonly ./...
go vet -mod=readonly ./...
go test -mod=readonly -race -count=1 -timeout=5m ./...
GOTOOLCHAIN=go1.26.12 go test -mod=readonly -race -count=1 -timeout=5m ./...
go run golang.org/x/vuln/cmd/govulncheck@v1.8.0 ./...
go test -cover -count=1 ./http3 ./internal/qpack ./internal/transport
go test -race -count=20 -run '^TestHTTP3UDPLoss$' ./http3
go test -run '^$' -fuzz '^FuzzHTTP3Settings$' -fuzztime=25s -parallel=2 ./http3
go test -run '^$' -fuzz '^FuzzFieldSection$' -fuzztime=25s -parallel=2 ./internal/qpack
LQUIC_H3_SOAK_REQUESTS=100000 go test -count=1 -timeout=6m -v -run '^TestHTTP3Soak$' ./http3
LQUIC_H3_SOAK_REQUESTS=2048 go test -race -count=1 -timeout=6m -v -run '^TestHTTP3Soak$' ./http3
# macOS 示例。Linux 可将 LQUIC_CHROME 设为 google-chrome
LQUIC_CHROME='/Applications/Google Chrome.app/Contents/MacOS/Google Chrome' go test -count=1 -run '^TestChromeHTTP3$' -v ./http3
bash scripts/test-xquic.sh
venv_dir=$(mktemp -d)
python3 -m venv "$venv_dir"
"$venv_dir/bin/python" -m pip install --only-binary=:all: 'aioquic==1.9.3'
"$venv_dir/bin/python" scripts/test-aioquic.py
```

## 生产放量前的验收

1. 根据业务的峰值并发、持续吞吐、请求体分布、P99、可接受错误率和每连接资源预算制定通过标准。在相同机器、证书、网络、拥塞控制和载荷下对比拟替换版本与 XQUIC，分别记录冷连接、复用、长上传、慢消费者和多租户场景。
2. 在目标平台实际执行 [CI](../.github/workflows/native.yml)。重点检查 Linux 的 GSO/GRO、ECN、套接字缓冲区、不同 MTU 和负载均衡路由。当前只在 macOS 上执行原生测试，交叉编译不能验证内核行为。
3. 在受控网络中扩大客户端和服务端组合，包括目标浏览器及线上代理。用真实网络分布验证延迟、突发丢包、连接迁移和带宽公平性。对 WebTransport、MoQT、多路径草案按版本单独验收。历史 draft-29、标准 qlog 导出和稳定 C ABI 等差异见[对比表](xquic_analysis.md)。
4. 做跨业务高低峰的长稳测试，记录进程内存、堆、协程、文件描述符、连接池、QPACK 阻塞和恢复耗时。压测结束后核对资源回落、拒绝率、GOAWAY、滚动升级和证书轮换。安排独立实现审查、持续模糊测试和依赖告警监控。
5. 小比例放量，按相同请求类型比较错误率、P99 和资源消耗。超过约定阈值时停止扩大流量，撤销新流量入口，调用 Shutdown 排空，超过截止时间后 Close，回退到上一个已验证的构建。上线系统如使用 Alt-Svc，还需考虑客户端缓存的有效期。
