# 在同一条 QUIC 连接上回显数据报和流

[上一节](./reliability)靠流偏移补齐了缺口。如果传送的是一条很快会过期的遥测消息，等它补齐还有价值吗？QUIC 也可以协商 DATAGRAM 扩展，允许应用发送不提供可靠重传的消息。本节沿一次真实的本地回显，对照这两种发送方式。

<ProtocolFigure kind="echo" />

## 复现两条输出

在[第一课准备的练习目录](./why#第一次运行-lquic)里执行以下命令。它使用系统分配的本地端口，输出的地址和时间戳可能不同。

~~~sh
go test -count=1 -v -run '^TestVerifiedLocalEcho$' ./examples/extensions
~~~

测试本身在本机回环地址启动两端，生成临时证书并验证服务端身份。找到这两行输出，前面的时间戳可以忽略。

```text
DATAGRAM response: echo: telemetry
stream response: reliable stream payload
```

第一行是一次保留消息边界的、不保证送达的数据报回显。第二行是可靠流上的字节。两者共用一条 QUIC v2 连接。两次都收到了回复，只能说明这次传输成功。要看丢包时会发生什么，需要主动制造缺口。

## 第一趟，谁决定等到回复再继续

沿同一个连接变量往下读。假如服务端未回复遥测消息，客户端会停在哪个函数？如果它一直没有走到开流的代码，能否说明 QUIC 要求所有流先等这条消息到达？

沿同一个连接变量往下读，找出第二次操作开始前还在等待谁。

[examples/extensions/main.go · L146–160](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L146-L160)

~~~go
conn, err := cl.Conn()
if err != nil {
	return err
}
if err := conn.SendDatagram([]byte("telemetry")); err != nil {
	return err
}
response, err := conn.ReceiveDatagram(ctx)
if err != nil {
	return err
}
if string(response) != "echo: telemetry" {
	return fmt.Errorf("unexpected DATAGRAM echo %q", response)
}
log.Printf("DATAGRAM response: %s", response)
~~~

第一段在等待 `ReceiveDatagram`，随后比较返回的字符串。若消息没有送到，程序就可能在打开流之前因超时退出。看看成功路径上第二次操作使用了哪个连接。

## 第二趟，流的两个方向怎样配合

先写入请求正文，再结束本端发送方向，最后读回显。留意下面的 `Close` 和 `ReadAll` 操作的是同一个对象。

[examples/extensions/main.go · L162–173](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L162-L173)

~~~go
stream, err := conn.OpenStreamSync(ctx)
if err != nil {
	return err
}
const payload = "reliable stream payload"
if _, err := io.WriteString(stream, payload); err != nil {
	return err
}
if err := stream.Close(); err != nil {
	return err
}
echo, err := io.ReadAll(io.LimitReader(stream, int64(len(payload)+1)))
~~~

先收到遥测回显，再打开可靠流，说明示例程序主动安排了顺序。流写完后关闭发送方向，服务端就能知道没有后续请求字节，客户端仍能从这个双向流读取回显。打开流的地方没有第二次拨号。若从程序启动一直计时到第二行输出，得到的是握手和两次应用交互的合计，还包含本机调度等开销。这个样例没有发送 HTTP 请求，不能拿它的耗时去核验前表的 HTTPS 首字节时刻。

## 把客户端的等待与服务端配对

[examples/extensions/main.go · L101–116](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/extensions/main.go#L101-L116)

~~~go
message, err := conn.ReceiveDatagram(ctx)
if err != nil {
	return err
}
if err := conn.SendDatagram(append([]byte("echo: "), message...)); err != nil {
	return err
}
stream, err := conn.AcceptStream(ctx)
if err != nil {
	return err
}
if _, err := io.Copy(stream, stream); err != nil {
	return err
}
if err := stream.Close(); err != nil {
	return err
~~~

`ReceiveDatagram` 取得的是一条消息，服务端给它加上 `echo: ` 后发回。流的读写却没有一条消息结束的内置标记。`io.Copy(stream, stream)` 从请求方向读，再从响应方向写，持续到读到 EOF 或出现错误。因而第二行响应中没有这个前缀。客户端关闭写方向后仍能继续读取服务端的内容。

假设为了观察丢失，你在测试副本中让服务端跳过第一次 `SendDatagram`。客户端会在 `ReceiveDatagram(ctx)` 等到错误或上下文结束，后面的流实验也走不到。这个阻塞来自示例程序安排的先后顺序。若应用希望两者独立推进，就要分别安排它们的收发。

[可靠流的语义](https://www.rfc-editor.org/rfc/rfc9000.html#section-2) · [DATAGRAM 的发送与接收](https://www.rfc-editor.org/rfc/rfc9221.html#section-5)

已经看过两种应用接口，现在追踪其中一次 `Write`。[它会变成几个帧、几个包、几份 UDP 数据报](./architecture)？
