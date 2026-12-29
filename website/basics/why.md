# 为什么需要 QUIC？

你在地铁上点开一篇文章。一个网页从点击到显示，要经历建立连接、发出请求、服务端处理和接收内容。假如网络往返一次需要 80 毫秒，光是开始发送第一条请求，要等多久？

QUIC 是一种运行在 UDP 之上的安全传输协议。它把建立连接和协商加密参数放在一起进行，还让同一条连接里的多条字节流分别按序交付。先用一张时间图看第一项改变能节约多少时间。

## 算一算第一条请求何时发出

**往返时间**（Round-Trip Time，RTT）是从一端发出信息到收到对端回应的时间。假设 RTT 为 80 毫秒，域名已解析，客户端已知道服务器支持哪些协议。双方第一次通信，不复用连接，不用早期数据，也没有丢包、Retry 或额外的证书往返。先忽略计算和传输大块数据的耗时。

<BasicFigure kind="time" />

按“下一步”比较同一时刻的两条路径。下表给出 80 ms 档的完整时间线。

| 客户端时钟 | HTTPS 经 TCP + TLS 1.3 | HTTPS 经 QUIC |
| --- | --- | --- |
| 0 ms | 发 TCP SYN | 发 Initial，内含 TLS ClientHello |
| 80 ms | 收到 SYN-ACK，发 ACK 和 ClientHello | 收到服务端握手消息，验证后可发首条 1-RTT 请求 |
| 160 ms | 验证服务端握手消息后发请求 | 理想情况下已收到首字节 |
| 240 ms | 理想情况下收到首字节 | — |

QUIC 把传输参数的协商和 TLS 握手放进同一轮通信。这个例子省掉了约 80 毫秒的等待。表中“可发请求”以客户端为观察点，服务端此时可能还没收到客户端的 Finished。

**复用连接时要重新计算。** 如果两条连接都已建立，下一次请求通常都可以直接发送。如果后端查询花了两秒，换协议也省不掉这两秒。页面性能要分阶段测量。

::: tip 0-RTT 的“零”指什么？
曾经连过的客户端，在服务端允许且具备恢复材料时，可以随第一批包发送早期数据。服务端可以拒绝它，早期数据还可能被重放。响应依然需要在网络中往返。参见 [RFC 9001 §4.6](https://www.rfc-editor.org/rfc/rfc9001.html#section-4.6)。
:::

## 一条连接能做几件事？

假设页面要加载一张大图和一个很小的样式表。HTTP/2 能把两个响应交错发送，但接收方 TCP 只提供一条按序交付的字节流。一处缺口可能挡住后面已经到达的两个响应。

QUIC 把多条**流**（Stream）放进同一条连接，每条流各自按序交付字节。图片所在流缺一块时，样式表所在流仍有机会先交付。两条流共享网络容量，丢包引发的拥塞控制仍会影响整体发送速度。

还有第三个问题。地铁出站后，手机从 Wi-Fi 切到蜂窝网络，地址变了。QUIC 可以用连接 ID 关联原连接，并验证新路径。能否迁移还取决于端点策略和路径是否可达。详见 [RFC 9000 §9](https://www.rfc-editor.org/rfc/rfc9000.html#section-9)。

## 服务器处理时间怎样影响首字节

先把前表的 80 ms 拆开。假设双向都要 40 ms，服务端另需 30 ms 查询数据。客户端 80 ms 时可发请求，服务端 120 ms 时收到、150 ms 时回复，客户端 190 ms 时才看到首字节。若是已经可用的连接，客户端从 0 ms 开始发请求，结果就是 110 ms。这两个数字的差距来自握手。再把后端查询改成 300 ms，两项都会多出 270 ms。

## LQUIC 怎样发出第一批握手数据

到连接启动处找第一个能把握手数据交给网络的时刻。下面的 `c` 是本端维护的一条连接。关注客户端分支的两个动词，先驱动 TLS，再尝试发送待发内容。

[internal/transport/connection.go · L444–457](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L444-L457)

~~~go
if err := c.tls.Start(ctx); err != nil {
	return c.failLocked(err)
}
c.started = true
c.state = StateHandshaking
if c.cfg.Role == Client {
	if err := c.pumpTLSLocked(); err != nil {
		return c.failLocked(err)
	}
	if err := c.flushLocked(); err != nil {
		return c.failLocked(err)
	}
}
return nil
~~~

在处理 TLS 事件时，客户端能在 Initial 级别拿到要发出的握手字节。`ClientHello` 表达客户端的握手提议。客户端不需要先收到一份来自服务器的传输层建连响应才能生成它。这就解释了表中第 0 ms 的一行。

[internal/transport/connection.go · L1192–1197](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1192-L1197)

~~~go
case tlsquic.WriteCrypto:
	if c.cfg.Role == Client && e.Level == tlsquic.LevelInitial {
		c.clientHello = append(c.clientHello, e.Data...)
	}
	o := c.cryptoWrite[e.Level]
	c.cryptoWrite[e.Level] += uint64(len(e.Data))
~~~

还有一步才能把 TLS 输出和表里的 Initial 联系起来。前面记下的 `o` 是这段握手数据的起始偏移。假设一段握手消息长 1,000 字节，当前分块上限为 900 字节，起点为 0。[后面的循环](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L1210-L1219)会排入两帧，第一帧从 0 开始携带 900 字节，第二帧从 900 开始携带剩余的 100 字节。

注意 `pending` 队列里是带加密级别的 CRYPTO 帧。到这里才有了 `flushLocked` 可以取出的内容。分成两帧不必额外等一次往返，前表的时间线假设第一批握手消息能顺利发出。

::: details 自测 · RTT 降到 20 毫秒，上表两种首字节时间各是多少？
按同样的简化条件，TCP + TLS 1.3 约需 3 个 RTT，即 60 毫秒。QUIC 约需 2 个 RTT，即 40 毫秒。若复用了连接，就不能继续套用这张首次握手表。
:::

**讨论题**　如果你只能在浏览器里观察一次页面加载，会用哪些时间点区分握手慢、后端慢和下载慢？

[阅读协议概览 · RFC 9000 §1](https://www.rfc-editor.org/rfc/rfc9000.html#section-1) · [查看回显测试](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main_test.go)


## 第一次运行 LQUIC

如果只想读图推演，直接进入[一个页面的五次请求](./page)。想先看到一条真实的响应，可以用 `main` 分支[在本机发送 HTTP/3 请求](../labs#在本机发送-http-3-请求)。

若要在本机对照课程代码，以下步骤只需准备一次。各章使用相同的源码版本，行号与当前开发分支可能不同。

准备 Git 和 Go。课程使用 [固定的源码快照](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/README.zh-CN.md)，要求 Go 1.26 或更新版本，推荐 Go 1.27.5。下列命令会创建单独的练习目录，无需改动你已有的工作区。

```sh
git clone https://github.com/luzhuzai/LQUIC.git lquic-lab
cd lquic-lab
git switch --detach f22c3da2f6179b71d7d61dfa765c130b24fd5639
go mod download
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
```

第一次下载依赖需要联网。最后一行启动本机回环测试，检查两种回显。稍后的[数据报与流实验](./echo)逐条讲解测试输出。

接下来把计时器停在刚收到第一个字节的时刻。浏览器此时只拿到了 HTML 的开头，[页面上的脚本从哪里来](./page)？
