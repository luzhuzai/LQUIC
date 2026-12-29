# 动手实验

## 跟着一份报文读代码

- **第一次读源码**　从[回环回显](./source/endpoints)开始，结合[握手模拟器](./experiments/handshake)读[握手状态机](./source/handshake)。观察服务端何时接纳连接，何时验证完成。
- **追踪丢失的两个字节**　先在[模拟器](./experiments/loss)算出 PN 3 的判丢时刻，再对照 [Go 测试回放](./source/retransmit#在同一个缺口处分三条路)。沿着待发帧、在途字节和接收缓冲查找 EF 的去向。
- **从线上的字节验证实现**　在[解析器](./experiments/parser)手算 Initial 的包号起点，进入[接收函数](./source/parse)核对解密范围，再用 [Wireshark](./experiments/wireshark)观察保护前后的差别。

## 交互实验目录

| 想观察什么 | 动手操作 |
| --- | --- |
| [握手模拟器](./experiments/handshake) | 逐步播放两端握手消息，定位密钥切换时刻 |
| [报文解析器](./experiments/parser) | 对照 v1 和 v2 Initial，试着截断输入 |
| [ACK Range](./experiments/ack) | 改变接收集合，查看每个字段的编码 |
| [RTT 修正](./experiments/rtt) | 改变确认延迟，比较原始值和修正值 |
| [丢包恢复](./experiments/loss) | 分别触发时间和包号判据 |
| [误判丢包](./experiments/late) | 用同一组确认比较固定与自适应阈值 |
| [拥塞窗口](./experiments/cwnd) | 画出慢启动与减半后的增长曲线 |
| [流量控制](./experiments/flow) | 调节单流及连接额度 |
| [多路复用](./experiments/mux) | 乱序投递两条流的片段 |
| [Wireshark](./experiments/wireshark) | 下载离线 PCAP，核对真实的 RFC 向量 |

## 队头阻塞对照

选择丢失的数据块，观察两种传输方式的可读范围，再点击“补齐缺口”。A 和 B 分别代表图片和样式表，数字表示在该资源中的顺序。每次只丢一个块，其他块均已到达。

<DeliveryLab />

这是交付顺序的简化模型，不会在浏览器里发送 UDP 包。详细假设和推演见[队头阻塞课](./basics/tcp)。

## 在本机发送 HTTP/3 请求

准备好 Git 和 Go 1.26 或更新版本后，用下面的命令运行 [HTTP/3 快速入门示例](https://github.com/luzhuzai/LQUIC/tree/main/examples/http3-quickstart)。示例位于 `main` 分支，v1.0.0 和课程快照都不包含它。这里单独克隆一份源码，保留后续实验使用的 `lquic-lab` 目录。

```sh
git clone --branch main https://github.com/luzhuzai/LQUIC.git lquic-quickstart
cd lquic-quickstart
go run ./examples/http3-quickstart
```

看到 `HTTP/3.0 200` 和 `Hello from LQUIC!`，说明客户端已验证临时证书，并通过本机 UDP 回环收到了预期响应。对照[客户端](./http3/client)和[服务端](./http3/server)两课，看看请求如何从 `http.Client` 到达 `http.Handler`。

## 本地实验环境

第一次运行请按照[第一章](./basics/why#第一次运行-lquic)准备 Git、Go 和练习仓库。以下命令都在练习仓库根目录运行，使用同一份 [f22c3da 源码](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/go.mod)。`-count=1` 禁用成功结果缓存，`-v` 让你能检查是否真的运行了指定测试。

## 传输与重组

```sh
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
go test -count=1 -v -run '^TestReassemblySparseAlternatingBytes$' ./internal/streams
go test -count=1 -v -run '^TestUDPLossReorderingAndKeyUpdate$' .
```

依次验证[两种回显](./basics/why)、[缺口阻塞读取](./basics/tcp)与[故障注入后的恢复](./basics/reliability)。第一项和第三项需要允许在本机回环地址收发 UDP。

## HTTP/3 全双工

```sh
go test -count=1 -v -run '^TestStreamingDuplexAndTrailers$' ./http3
```

确认服务端可以在上传结束前发回响应。尝试在[第四章](./basics/stack)的代码里找到谁在等待 `feedback`，再沿[第五章](./basics/architecture)的路径追踪流数据。

## 版本与帧格式

```sh
go test -count=1 -v -run '^TestInitialPacketVectors$' ./internal/packetprotection
go test -count=1 -v -run '^TestVersionNegotiationRoundTrip$' ./internal/wire
go test -count=1 -v -run '^TestRFC9221DatagramWireVectors$' ./internal/wire
```

先读[两个版本的包头](./basics/versions)和[DATAGRAM 的长度字段](./basics/rfc)，再看测试向量。能分别解释完整字节对比和编解码往返检查的差异，就完成了这一组实验。

## 如何确认运行成功

每个测试名都应出现在 `=== RUN` 和 `--- PASS` 后。若看到 `no tests to run`，即使最后有 PASS 也没有执行目标用例。用 `git rev-parse HEAD` 核实版本，检查路径和测试名称的大小写。若测试超时，先区分依赖下载失败、回环 UDP 权限问题和测试内等待，再带着脱敏的错误信息到[学习社区](./community)交流。
