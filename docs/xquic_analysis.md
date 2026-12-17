# LQUIC 自研协议栈与 XQUIC 对比

本次对比以[固定版本的 XQUIC 说明](https://github.com/alibaba/xquic/blob/f1528a8d91fc52ed662df147c2efab4e00a4e88c/README.md)及其[测试程序](https://github.com/alibaba/xquic/tree/f1528a8d91fc52ed662df147c2efab4e00a4e88c/tests)为基准。LQUIC 的实现和测试均在本仓库。下文分开记录实现范围、独立对端互通、同栈测试和交叉编译，避免从一个场景推断全部协议能力。

## 实现边界

- [Go 模块](../go.mod)的语言版本为 Go 1.26.0，推荐工具链为 1.27.5。TLS 1.3 由标准库提供握手和流量秘密。HKDF 标签、版本盐、AEAD、头保护、包号重建、密钥阶段和使用上限由 LQUIC 管理。依赖包括 ChaCha20、Huffman、HTTP 结构化字段和套接字系统调用。当前模块不依赖第三方 QUIC、HTTP/3、WebTransport 或 QPACK 引擎。
- [连接入口](../connection.go)支持应用驱动的收发循环。[客户端](../client)和[服务端](../server)提供 UDP 端点。服务端先按 CID 找到连接，收到认证数据后才能改变传输状态。服务端接收连接的时间早于 TLS 握手完成，普通应用应调用 `AwaitHandshake`。客户端 `ConnectContext` 等待握手完成。
- 连接锁保护包号空间、密钥、路径、ACK 和调度状态。流管理器按流处理读写和接收额度。调用方可在不同流上并行收发。自管 UDP 端点必须在无数据到达时继续驱动定时器，且不要在持锁回调中重入连接。
- 早期版本的协议包已重组。当前路径为 [wire](../internal/wire)、[packetprotection](../internal/packetprotection)、[tlsquic](../internal/tlsquic)、[transport](../internal/transport) 等。旧自定义报文格式没有保留。[当前 README](../README.md) 列出了 0-RTT、多路径和动态压缩的协商条件、行为和测试入口。

## 逐项对比

| 能力 | XQUIC 对照 | LQUIC 当前实现与限制 |
| --- | --- | --- |
| 版本 | 基准版本列出 QUIC v1 和 draft-29 | 支持 v1、v2、兼容版本协商和不兼容版本重试。未实现历史 draft-29。XQUIC 对端覆盖共同支持的 v1，另用 aioquic 验证 v2 |
| TLS 与加密 | 可选 BoringSSL 或 BabaSSL | Go TLS 1.3，AES-128-GCM、AES-256-GCM、ChaCha20-Poly1305。覆盖密钥更新、乱序旧密钥、Retry 完整性和 AEAD 使用上限。未开放自定义 TLS 提供者 |
| 连接与流 | 以 RFC 9000 为共同基线 | 双向和单向流、稀疏重组、取消、最终大小校验、按读取量更新的信用、并发流额度回收、地址验证、连接迁移、无状态重置及关闭 |
| 拥塞和恢复 | 列出 NewReno、CUBIC、BBR、BBRv2 | 同名算法均可选择。测试覆盖模型状态迁移、丢包、ECN、节奏控制和路径重置。BBR 系列是本仓库的 Go 实现，尚未进行与 XQUIC 或内核的多网络公平性评估 |
| 会话恢复 | 支持会话恢复和 0-RTT | 使用按版本隔离的会话票据、记忆的传输参数和显式可重放的双向流请求。支持拒绝后按新额度的 1-RTT 回退。HTTP/3 常规请求等待握手，跨节点防重放由应用部署 |
| HTTP/3 与 QPACK | RFC 9114、9204 | 原生控制流、QPACK 动态表和反馈、流式请求和响应、信息响应、尾部字段、连接复用、取消、推送、优先级、CONNECT、GOAWAY。与 XQUIC 验证 v1 基本收发，与 aioquic 验证 v1/v2 并发 POST、QPACK、正文和双向尾字段。见[H3 验收记录](http3_production.md) |
| 不可靠消息 | RFC 9221 | QUIC DATAGRAM、扩展 CONNECT 数据报路由和可靠 DATAGRAM Capsule。已测 LQUIC 客户端与 XQUIC 服务端的 QUIC DATAGRAM。消息受路径负载和协商帧长约束 |
| 路由 CID | 基准 README 引用 QUIC-LB draft-13 | 采用 [draft-22](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html) 的可见或 AES 加密服务器标识，已接入 Retry、首个服务端 CID、首选地址和后续轮换。外部负载均衡器集群、密钥分发及配置轮换由部署方管理 |
| 多路径 | 基准 README 标注较早的 draft-05、06 | 实现 [draft-21](https://www.ietf.org/archive/id/draft-ietf-quic-multipath-21.html) 路径协商、独立包号、nonce、ACK、CID、恢复、迁移、备用与放弃。历史草案的线格式有差异，未验证与 XQUIC 多路径互通 |
| WebTransport 与 MoQT | 单独以对应草案验收，不能从基础 HTTP/3 支持推断具体草案版本 | [WebTransport](../http3/README.md) 按 draft-17，兼容 draft-16 的设置项，可靠重置按 draft-11。[MoQT](../moqt/README.md) 按 draft-22，经 WebTransport 支持发布、订阅、对象和中继。只验证了本栈双方 |
| 运维和平台 | C 库，支持多种桌面及移动平台，基准 README 列出 qlog | Go 包，提供 QUIC 路径和连接统计、HTTP/3 请求准入计数与客户端连接快照。尚无标准 qlog 导出、稳定 C ABI、移动端 SDK 或线上规模验证。Linux 实现 UDP GSO/GRO，其他平台使用普通 UDP 收发 |

## 八个阶段的实现和验收入口

### 1. 报文、TLS 和连接状态机

[报文编解码](../internal/wire)处理变长整数、版本相关长包头、短包头、VN、Retry、合并报文和帧边界。[连接](../internal/transport/connection.go)维护 Initial、Handshake、Application 三个包号空间，0-RTT 和 1-RTT 共用应用包号。按加密级别检查帧和传输参数，拒绝未发送包号的 ACK。认证失败的包丢弃，协议错误映射为传输错误。关闭和排空按三倍 PTO 计时，空闲超时静默结束。

[版本协商](../internal/transport/version.go)通过 TLS 认证的 version_information 检查降级。Retry 更新初始密钥，保留原始目标 CID 和握手字节。[密钥轮换](../internal/transport/key_update.go)保留上一代读密钥以接收乱序包。[AEAD 计数](../internal/transport/aead_limit.go)跨路径合计同代发送用量，跨密钥统计认证失败的包。发送预算和节奏检查通过后才消耗密钥额度。

验证包括 [v1/v2 完整 Initial 字节向量](../internal/packetprotection/initial_vectors_test.go)、[ChaCha20 与多路径 nonce](../internal/packetprotection/protection_test.go)、[密钥上限](../internal/transport/aead_limit_test.go)、[版本降级](../internal/transport/ack_test.go)、[关闭](../internal/transport/close_test.go)及[公开 API 收发循环](../connection_test.go)。

### 2. ACK、恢复和拥塞控制

[恢复模块](../internal/recovery)检查 ACK 区间，估计 RTT，按包阈值和时间阈值判丢，驱动 PTO、持续拥塞判断和 ECN 验证。PTO 探测保留原包在途状态。重传由连接重排仍有必要的帧，使用新包号。ACK 区间上限为 64，淘汰的旧区间通过包号下界防止重复交付。NewReno 为默认控制器，[CUBIC 和两代 BBR](../internal/congestion)可通过配置切换。

[UDP 故障注入](../loss_integration_test.go)丢弃首个 Initial 和三个数据包，制造两次乱序和一次重复。使用 8 KiB 流窗口及 16 KiB 连接窗口，校验 130000 字节重组、换钥后发送、反向流与连接统计。

### 3. 流和流控

[流实现](../internal/streams)稀疏分配 1 KiB 数据块和位图，处理重叠、间隙、FIN、STOP_SENDING、RESET_STREAM 及可靠前缀重置。[流控](../internal/flowcontrol)用最大偏移和最终大小计费。取消读取也要返还可释放的连接额度。只有流的两个方向都结束且发送义务完成，才归还 MAX_STREAMS 额度。保留最近 1024 个已关闭流的完整校验信息，更旧流以区间防止重新打开。已回收但还未被应用接收的流最多缓存 256 个。

[CRYPTO 重组](../internal/transport/crypto_rx.go)按加密级别用稀疏索引记录重传和重叠，单级最大结束偏移为 16 MiB，丢弃对应密钥时释放。验证见[流回收](../internal/transport/stream_recycle_test.go)、[可靠重置](../internal/transport/reliable_reset_test.go)与[重组测试](../internal/transport/crypto_rx_test.go)。

### 4. 会话恢复和早期数据

提交早期流时保存原始请求，按包长和记忆的流控参数分片，按对端授予的额度继续发送。拒绝时清除推测性发送额度和 0-RTT 待发送帧，用本次握手认证的限额重建发送状态。默认拒绝早期数据。票据缓存与 NEW_TOKEN 地址缓存独立。

[0-RTT 集成测试](../zero_rtt_test.go)包含接受、拒绝、服务重启和缩小窗口后重发 41800 字节。另有独立 XQUIC 对端签发票据、恢复及接受早期流的测试。重放敏感的下单、扣款等操作不应通过早期流发送。

### 5. 地址、CID、路由和数据报

[服务端](../server)支持地址绑定的 Retry、NEW_TOKEN、首选 IPv4/IPv6 地址、CID 别名路由和无状态重置。Retry 令牌有效期为 10 分钟，NEW_TOKEN 为 24 小时。默认密钥随端点生成。重启后要验证之前的地址令牌或生成相同的重置令牌，需要稳定的 `AddressTokenKey` 或 `StatelessResetKey`。地址验证前限制发送字节，路径挑战通过验证后才切换业务流量。

[CID 与地址测试](../client/cid_integration_test.go)覆盖重启后重置、首选地址和 CID 轮换。[示例](../examples/quic-lb)验证路由编码和实际连接共用同一生成器。[对端测试](../xquic_interop_test.go)覆盖 RFC 9221 数据报。

### 6. HTTP/3、WebTransport 和 MoQT

[QPACK](../internal/qpack)覆盖静态表、动态插入、复制、驱逐、阻塞、确认与取消。HTTP/3 按源复用连接，流式传输正文，并隔离请求取消和连接关闭。WebTransport 通过扩展 CONNECT 区分会话，路由双向流、单向流与 HTTP 数据报，处理来源检查、应用协议、会话流控、可靠重置、排空和关闭。配置和限制见 [HTTP/3 指南](../http3/README.md)。

[MoQT 端到端测试](../moqt/native_test.go)在同一 QUIC 连接建立两个 WebTransport 会话，验证发布、别名转换、实时转发、并发 FETCH、订阅补齐、暂停、恢复与完成。中继支持单发布者和内存缓存。直接 moqt:// 入口、上游中继发现、范围过滤器集合、持久化和全局缓存预算均未提供。业务方需在会话接入前完成授权，按生命周期移除缓存轨道。详见[中继边界](../moqt/README.md)。

### 7. Multipath QUIC

[传输集成](../internal/transport/multipath.go)在双方同意后启用分路径保护和发送调度。路径各自维护 CID、包号、ACK、RTT、恢复和拥塞预算。TLS 密钥与流控由连接共享，nonce 包含 32 位路径 ID。路径验证和迁移保留原有包号空间。关闭路径会移交未交付的帧，收到对端放弃通知后保留路由别名三个 PTO。每个路径 ID 同时维护一个验证候选地址。配置限定本连接可用的路径 ID 数量。

验证包括[两个真实 UDP 套接字传输 90000 字节及单路径回退](../client/multipath_test.go)、[非零路径迁移和 NAT 重绑定](../internal/transport/multipath_migration_test.go)、[主路径退出后再次迁移、换钥和流控](../client/primary_path_test.go)。路径号 0 可以退出，应用不能主动放弃最后一条可用路径。

### 8. 互操作、平台与性能

本轮 HTTP/3 验证环境为 macOS arm64、Apple M2、Go 1.26.12 和 Go 1.27.5。使用以下命令复查源码、依赖、竞态与 RFC 向量。

```sh
go mod verify
go list -deps -mod=readonly ./...
go build -mod=readonly ./...
go vet -mod=readonly ./...
go test -mod=readonly -count=1 ./...
GOTOOLCHAIN=go1.26.12 go test -mod=readonly -race -count=1 ./...
go test -count=1 -run 'TestInitialPacketVectors|TestInitialSecrets|TestChaCha20ShortHeader|TestPathNonce' ./internal/packetprotection
```

#### 独立 XQUIC 对端

[脚本](../scripts/test-xquic.sh)固定 XQUIC、BoringSSL 和 libevent 的 Git 提交。第三方源码只用于临时构建的独立对端进程。没有设置 `XQUIC_BIN` 时普通 Go 测试会跳过这些用例。运行脚本或显式设置目录可复现。

```sh
bash scripts/test-xquic.sh
# 已有上述版本的对端时
XQUIC_BIN=/absolute/path/to/build/tests go test -count=1 -timeout=2m -v -run '^TestXQUIC' .
```

| 测试组合 | 实际验证内容 | 本机结果 |
| --- | --- | --- |
| LQUIC 客户端 → XQUIC 服务端 | QUIC v1 流回显、HTTP/3 请求响应，分别传输 16500 字节 | 两项通过 |
| XQUIC 客户端 → LQUIC 服务端 | QUIC v1 流回显、HTTP/3 请求响应，分别传输 16500 字节 | 两项通过 |
| LQUIC 客户端 → XQUIC 服务端连续两次连接 | DATAGRAM、TLS 恢复、确认使用 0-RTT 并收到早期流回显 | 通过 |

LQUIC 测试客户端只信任本次生成的临时证书并校验 `localhost`。XQUIC 示例服务端曾在 Go 1.26.0 和 1.27.3 的默认组配置下出现握手超时。当前[测试配置](../xquic_interop_test.go)包含 `SecP256r1MLKEM768`、`CurveP256` 和 `X25519`，在首个 ClientHello 中提供 P-256 密钥份额。测试通过并不能证明实际协商到了混合组。示例服务端使用 `-x 1019` 生成合规的响应伪头。库的默认 TLS 组保持不变，本轮复用固定提交的本地测试二进制。

#### 独立 QUIC v2 对端

[aioquic 互操作脚本](../scripts/test-aioquic.py)把 Go 示例和 [H3 测试对端](../http3/aioquic_test.go)编译为独立进程，只在回环地址通信。原始流及 QUIC DATAGRAM 场景固定 v2，HTTP/3 另分别固定 v1 和 v2。双方使用默认 TLS 组并校验服务端证书。执行需要 Python 3.10 以上的虚拟环境、OpenSSL 或 LibreSSL 及 Go。下列命令在临时目录中安装测试依赖，运行时另建临时目录存放证书和可执行文件。

```sh
venv_dir=$(mktemp -d)
python3 -m venv "$venv_dir"
"$venv_dir/bin/python" -m pip install --only-binary=:all: 'aioquic==1.9.3'
"$venv_dir/bin/python" scripts/test-aioquic.py
```

| 方向 | 验证内容 | 本机结果 |
| --- | --- | --- |
| aioquic 客户端 → LQUIC 服务端 | 证书校验、DATAGRAM、128000 字节流回显 | 通过 |
| LQUIC 客户端 → aioquic 服务端 | 证书校验、DATAGRAM、可靠流回显 | 通过 |
| LQUIC 客户端 → 要求 Retry 的 aioquic 服务端 | v2 Retry 后完成同一组测试 | 通过 |

aioquic 1.2.0 和 1.9.3 均额外通过 HTTP/3 四组测试。每个版本分别用 LQUIC 作客户端和服务端，各在 QUIC v1、v2 上传输 8 个请求，每组预热 1 个后并发 7 个。每条请求校验 16384 字节正文、回显和双向尾部字段。CI 使用 1.9.3。该版本还通过了 [HTTP 数据报扩展 CONNECT 的四组互通](../http3/aioquic_datagram_test.go)，覆盖相同的角色和 QUIC 版本组合。1.2.0 不支持独立启用这一选项，脚本明确跳过。

#### Chrome 客户端

[浏览器测试](../http3/chrome_test.go)使用独立临时配置、本次生成的证书公钥和强制 QUIC 参数启动无头 Chrome。Chrome 159.0.8154.59 在 v1 上通过页面和 4 个脚本的收发与执行测试。未覆盖自动发现、公网证书、WebTransport 浏览器互通或其他浏览器。

#### 故障、模糊测试和平台

```sh
go test -race -count=10 -run 'TestUDPLoss|TestZeroRTT' .
go test -race -count=10 -run 'TestMultipath' ./client ./internal/transport
for target in FuzzVarInt FuzzHeader FuzzFrames; do
    go test -run '^$' -fuzz "^$target$" -fuzztime=10s -parallel=2 ./internal/wire
done
go test -run '^$' -fuzz '^FuzzTransportParameters$' -fuzztime=10s -parallel=2 ./internal/transport
```

四组 10 秒模糊测试一次合计执行 2,663,468 次，未发现失败输入。短时测试只能提供回归依据。macOS 本地执行了 IPv4/IPv6 回环测试。本轮使用 Go 1.27.5 和 `CGO_ENABLED=0` 对 linux/amd64、linux/arm64、windows/amd64、freebsd/amd64、darwin/amd64、android/arm64 六个目标交叉编译通过。以 Linux 为例，可用 `GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -mod=readonly ./...` 复查。

[CI](../.github/workflows/native.yml)配置了 Linux、macOS、Windows 原生测试和独立的 aioquic 互操作测试。Linux 上还验证 Go 1.26、1.27 的最新补丁，运行模块校验、govulncheck、HTTP/3 长连接和模糊测试。XQUIC 作业可手动启动。Linux 上用 `LQUIC_REQUIRE_GSO=1 go test -count=3 -v ./internal/udpio` 强制验证 GSO/GRO 和 ECN。此次未在 Linux 或 Windows 原生系统执行，未验证远端 CI。UDP 层复用缓冲区，接收重组和加解密仍有内存复制。

#### 微基准

```sh
go test -run '^$' -bench . -benchmem -count=3 ./internal/packetprotection ./internal/transport
```

Apple M2、darwin/arm64、Go 1.27.3 的一次本地记录。耗时为三次运行的中位数。

| 基准 | 测量对象 | 耗时 | 每次分配 |
| --- | --- | ---: | ---: |
| BenchmarkProtect1200 | AES-128-GCM Seal，1162 字节明文，22 字节关联数据 | 360.5 ns | 1296 B，2 次 |
| BenchmarkOrderedPacketRanges | 连续包号插入 ACK 区间 | 3.471 ns | 0 B，0 次 |
| BenchmarkCryptoReassembly | 64 KiB CRYPTO 数据逆序分片重组 | 16.247 µs | 141568 B，67 次 |

上表是单个函数的历史测量值。[本轮 HTTP/3 端到端测试](http3_production.md)覆盖单机回环吞吐和尾延迟。生产网络容量、长周期内存趋势、跨网络公平性和更多浏览器组合仍需验证。

## 规范索引

[QUIC 传输 RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html)、[TLS 与包保护 RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)、[恢复 RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html)、[版本协商 RFC 9368](https://www.rfc-editor.org/rfc/rfc9368.html)、[QUIC v2 RFC 9369](https://www.rfc-editor.org/rfc/rfc9369.html)、[HTTP/3 RFC 9114](https://www.rfc-editor.org/rfc/rfc9114.html)、[QPACK RFC 9204](https://www.rfc-editor.org/rfc/rfc9204.html)、[DATAGRAM RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html)、[HTTP 优先级 RFC 9218](https://www.rfc-editor.org/rfc/rfc9218.html)。
