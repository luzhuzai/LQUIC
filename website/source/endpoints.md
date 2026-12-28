# 用回环测试启动客户端和服务端

[双端循环](./architecture)里由测试函数交替推进两端。这次交给 LQUIC 的客户端和服务端包驱动，测试只负责启动、交换应用数据以及检查结束条件。

这节要让同一个程序先完成一次数据报回显，再完成一次可靠字节流回显。先问一个问题。客户端发完字节后，服务端如何知道该结束读取？DATAGRAM 有消息边界，双向流则只有两个独立的发送方向。双方需要约定长度、结束符或写半关闭。这个例子选择写半关闭。

从可重复运行的 TestVerifiedLocalEcho 开始。它构造回环证书，把证书保存到测试临时目录供客户端信任，再把服务端绑定到 `127.0.0.1:0`。端口 0 让系统选一个可用端口。客户端需要使用启动后的实际地址。

<EngineeringFigure kind="endpoints" />

## 从测试启动两端

在教学快照根目录执行 `go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions`。不需要事先启动后台进程。下面就是启动代码，可以在 `srv.Start()` 和 `runClient` 处各设一个断点。

[examples/extensions/main_test.go · L29–49](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main_test.go#L29-L49)

~~~go
srv, err := server.New(server.Config{
	Addr: "127.0.0.1:0", TLSConfig: &tls.Config{Certificates: []tls.Certificate{cert}}, QUICConfig: config,
})
if err != nil {
	t.Fatal(err)
}
if err = srv.Start(); err != nil {
	t.Fatal(err)
}
defer srv.Close()
ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
defer cancel()
addr := srv.Addr().String()
done := make(chan error, 1)
go func() { done <- serve(ctx, srv) }()
if err = runClient(ctx, addr, "localhost", ca); err != nil {
	t.Fatal(err)
}
if err = <-done; err != nil {
	t.Fatal(err)
}
~~~

跟踪三个值。监听后 `addr` 的端口由系统分配，不要把 0 传回客户端。`ca` 是刚才导出的证书路径。`done` 容量为 1，因此服务端结束时即使测试主流程暂时没读结果，也能提交这一次错误值。

## 先监听，再并发驱动两端

服务端先 New，再 Start。测试在 goroutine 中运行 serve，主测试调用 runClient，最后从通道取回服务端错误。若在同一 goroutine 中先阻塞于 Accept，再启动客户端，就没有人发第一个包。

[examples/extensions/main.go · L94–100](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L94-L100)

~~~go
conn, err := srv.Accept(ctx)
if err != nil {
	return err
}
if err := lquic.AwaitHandshake(ctx, conn); err != nil {
	return err
}
~~~

Accept 得到对象后还要等握手。客户端用实际 UDP 地址连接，用 localhost 验证证书身份。地址决定往哪里发送，服务名决定验证哪个身份，两者可以有不同的字符串表示。

## 两次回显各自检查什么

先看 DATAGRAM 的 `telemetry` 回复，再看双向流的 `reliable stream payload`。前者保留消息边界，后者由写半关闭传达结束，服务端的 `io.Copy` 可以因此读到 EOF。例程最后用 Shutdown 给在途数据留下处理时间。

如果测试超时，优先定位是 Accept、AwaitHandshake、ReceiveDatagram 还是流读操作没有返回。示例依次等待两种回显，一次数据报丢失就可能使它根本没走到开流。

## 为什么 Close 之后还能继续读

在客户端，预期载荷是 `reliable stream payload`。写完后关闭本端的发送方向，随后从同一条双向流读取对端发送的数据。

[examples/extensions/main.go · L166–180](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L166-L180)

~~~go
const payload = "reliable stream payload"
if _, err := io.WriteString(stream, payload); err != nil {
	return err
}
if err := stream.Close(); err != nil {
	return err
}
echo, err := io.ReadAll(io.LimitReader(stream, int64(len(payload)+1)))
if err != nil {
	return err
}
if string(echo) != payload {
	return fmt.Errorf("unexpected stream echo %q", echo)
}
log.Printf("stream response: %s", echo)
~~~

服务端用同一个对象作为 `io.Copy` 的目标和来源。读的一侧接收客户端发来的字节，写的一侧把字节发回客户端。两个方向各有偏移，因此这里不会循环读取自己刚写入的内容。

[examples/extensions/main.go · L108–120](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L108-L120)

~~~go
stream, err := conn.AcceptStream(ctx)
if err != nil {
	return err
}
if _, err := io.Copy(stream, stream); err != nil {
	return err
}
if err := stream.Close(); err != nil {
	return err
}
// FIN only queues the last stream frame. Keep the UDP socket open
// until the echo has been acknowledged or the exchange times out.
return srv.Shutdown(ctx)
~~~

客户端的 FIN 让服务端复制循环可以读到 EOF，服务端再关闭自己的发送方向，客户端的 `ReadAll` 才能在收到期望长度后正常结束。限制为 `len(payload)+1` 的目的也值得推敲。假如对端多回了一个字节，刚好限制在原长度会把多余字节隐藏起来，多留一个位置就可以在内容比较时发现错误。

在测试输出里找 `DATAGRAM response: echo: telemetry` 和 `stream response: reliable stream payload`。如果只有第一行，先确认双向流的两个写方向有没有按上述顺序关闭，再查[发送队列](./queue)里的 FIN。

## 在回环地址核对两份回显 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestVerifiedLocalEcho`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main_test.go#L16)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
~~~

观察 `srv.Accept` 与服务端读取正文之间的距离。期间可能收到了许多份 UDP 输入，却只建立了一条连接。下一步从[服务端收取一份短头数据报](./udp)看它如何找到已有连接。

**核对依据**　[examples/extensions/main.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go) · [examples/extensions/main_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main_test.go) · [server/server.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/server.go#L162) · [client/client.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/client/client.go#L126)
