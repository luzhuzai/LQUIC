# 服务端如何接收 UDP 数据报并分发给流

刚才的[回环程序](./endpoints)在同一条连接上先收消息再读流。服务端的 UDP 套接字并不知道应用正等哪一种输入。先沿收到的目标 CID 找到连接，再看帧把数据送到哪里。

跟踪服务端收到的一个已建立连接的短头包。输入切片很快就被回收，应用却可能稍后才读到其中的 GH。这两个字节是在哪一步被保存下来的？

## 一次接收经过哪些交接点

<EngineeringFigure kind="udp" />

假设短头的 DCID 长度约定为 8，首字节是 `0x41`。它与 `0xc0` 按位与得到 `0x40`，且至少有 9 字节时，就能截取 `data[1:9]` 查表。此时还没有解密，路由匹配只回答“该交给哪个连接试着处理”。

[server/packet_loop.go · L107–119](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go#L107-L119)

~~~go
data := in.buffer
var peer peerConn
var primary string
if len(data) >= 1+s.cidLen && data[0]&0xc0 == 0x40 {
	s.mu.Lock()
	if route, ok := s.routes[string(data[1:1+s.cidLen])]; ok {
		primary, peer = route, s.active[route]
	}
	s.mu.Unlock()
}
if current.conn != peer.conn {
	flush()
}
~~~

为什么先查 `routes` 再查 `active`？连接可以有多个可用 CID。把 CID 映射到稳定键之后，更换对端使用的 CID 时仍能找到同一个连接对象。找不到路由时，下面的通用路径还有机会处理输入。

readPackets 从 Socket.ReadDatagram 取得切片、远端地址和 ECN，封装为 udpInput 交给 packetLoop。receiveBatch 用固定的 CID 长度尝试查询 routes 和 active。长头或未命中的报文转交通用路径 handleDatagramOn，不能仅凭首字节就创建可供应用使用的连接。

[server/packet_loop.go · L120–136](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go#L120-L136)

~~~go
if peer.conn == nil {
	s.handleDatagramOn(in.socket.UDPConn, data, in.remote, in.ecn)
} else {
	key, current = primary, peer
	path := transport.Path{Local: localEndpoint(in.socket.UDPConn), Remote: addrPort(in.remote)}
	received, err := s.scheduler.Receive(peer.conn, data, path, in.ecn)
	if !received {
		s.detectResetOn(in.socket.UDPConn, data, in.remote)
	}
	if err != nil {
		peer.conn.Close(err)
	}
}
udpio.ReleaseDatagram(in.buffer)
if count >= 16 || len(input) == 0 || time.Since(start) >= 100*time.Microsecond {
	break
}
~~~

快速路径把本地地址和远端地址拼成 Path，交给 scheduler.Receive。连接层处理头部、验证保护并分派帧。若收到 STREAM，其待交付字节要进入重组缓冲。输入使用结束后调用 ReleaseDatagram，外部代码不能保留指向已归还区域的借用视图。

## 从 UDP 密文到流重组块

从 `scheduler.Receive` 继续，连接先完成[解密与帧解析](./parse)。跟踪一个已建立的单路径连接。UDP 输入切片里存放的是受保护的包。短头路径尝试解密时，连接会把可复用的明文缓冲作为目标传给 `OpenOnPathInto`。

[internal/transport/key_update.go · L333–341](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/key_update.go#L333-L341)

~~~go
dst := c.opened[slot][:0]
if cap(dst) < len(packet) && len(packet) <= 4096 {
	dst = make([]byte, 0, max(1536, len(packet)))
	c.opened[slot] = dst
}
plain, err := candidate.keys.OpenOnPathInto(dst, id, pn, trial[:start], packet[start:])
if err != nil {
	continue
}
~~~

帧解析器拿到明文。走 `ParseFrameViews` 路径时，下面的 `borrow` 为真。三下标切片把容量限定到本帧末尾，仍与明文共享底层存储。若走复制分支，帧才会持有独立的字节。

[internal/wire/frames.go · L891–896](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/wire/frames.go#L891-L896)

~~~go
if borrow {
	f.Data = src[off : off+n : off+n]
} else {
	f.Data = append([]byte(nil), src[off:off+n]...)
}
return f, off + n, nil
~~~

假设帧中是流 0 从偏移 6 开始的 GH，流还没关闭。分派函数进入这一段。

[internal/transport/connection.go · L908–920](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L908-L920)

~~~go
st, err := c.getOrOpenPeerReceiveStreamLocked(x.StreamID)
if err != nil {
	return err
}
if level == tlsquic.LevelEarly {
	st.MarkEarlyData()
}
if err := st.Receive(x.Offset, x.Data, x.Fin); err != nil {
	if errors.Is(err, streams.ErrStreamReset) {
		return nil
	}
	return err
}
~~~

`x.Data` 作为切片传入不会自动获得新的底层存储。下一包解密可能复用这块明文区。顺着 `st.Receive` 进入[重组逻辑](./reassembly)，预算检查通过后才会调用 `put`。

[internal/streams/reassembly.go · L100–109](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/streams/reassembly.go#L100-L109)

~~~go
func (r reassembly) put(offset uint64, p []byte) {
	for len(p) > 0 {
		k := offset / blockSize
		b := r[k]
		if b == nil {
			b = receiveBlocks.Get().(*receiveBlock)
			r[k] = b
		}
		pos := int(offset % blockSize)
		n := copy(b.data[pos:], p)
~~~

块长 1024，本例 `k=0`、`pos=6`、`n=2`。`copy` 把 G 和 H 放到接收块的 6、7 号位置。到这里，外层可以归还 UDP 输入区，连接也可以复用解密缓冲，流的接收块仍保留 GH，直到偏移 4 上的 EF 到达并被应用一起读走。三块内存的释放或复用时刻各不相同。

## 返回方向有自己的调度

批次切换连接或结束时，flush 会调用 RunDue 和 flushPeer。接收一个包可能没有立即输出，例如仍在等待延迟 ACK。也可能因处理多项待发任务而输出多个数据报。观察路径时，把入站的地址与最终采用的活动路径分开记录，不能因看见新来源便直接覆盖原地址。下方测试聚焦路径保持。

## 验证短头包不会随意改写活动路径 {#对照实验}

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestHandleDatagramKeepsOriginalPath`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/address_test.go#L26)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestHandleDatagramKeepsOriginalPath$' ./server
~~~

收包时，CID 查表和打开载荷是两步。为了把每个偏移都和已知字节核对，接下来换成一份有公开测试向量的 [Initial 长头包](./parse)，看看哪些字段必须等解除保护后才能使用。

**核对依据**　[server/packet_loop.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/packet_loop.go) · [server/server.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/server/server.go#L214) · [internal/transport/connection.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/transport/connection.go#L473) · [internal/udpio/socket.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/internal/udpio/socket.go)
