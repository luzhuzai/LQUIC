# Media over QUIC 中继如何转发与补取对象

直播中继先收到了第 2 组的最新画面，随后才收到第 1 组的两个对象。新订阅者既想马上看到直播，又要补回早先内容。能否直接按收到 QUIC 包的顺序保存，再按同一顺序播放？

本页按快照使用的 **MOQT draft-22**，跟随 `TestNativeWebTransportRelay` 的数据回答。它用字符串模拟媒体载荷，演示对象传送和中继行为，不涉及音视频解码。

## 请求 ID、轨道别名和对象位置各管什么

| 量 | 测试里的值 | 用途 |
| --- | --- | --- |
| 轨道名 | 命名空间只有一个元素 `demo`，轨道名 `video` | 发布者和订阅者用它描述同一内容 |
| 轨道别名 | 上游 42，下游由中继分配 | 连接到相应会话的对象无需反复发送完整名称 |
| 请求 ID | 两个会话各自首次请求均为 0 | 关联本会话的请求与响应 |
| 对象位置 | 组 2 对象 3，组 1 对象 5、8 | 在轨道内定位内容，不依赖包号和到达顺序 |

应用可以把一段可独立起播的内容映射为一组，把部分媒体单元映射为对象。如何切分取决于封装，不能假设一帧一定对应一个对象。实时订阅负责继续转发，FETCH 请求取回已有范围。可靠流能补传流字节，却无法让中继凭空恢复从未收到或没有保留的对象。

<AppFigure kind="moq" />

## 两次 CONNECT 如何进入同一个中继

[moqt/native_test.go · L36–52](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/native_test.go#L36-L52)

~~~go
broker := NewBroker()
failed := make(chan error, 2)
handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	session, ok := webtransport.SessionFromContext(r.Context())
	if !ok || r.Header.Get("WT-Available-Protocols") != `"moqt-22"` {
		http.Error(w, "missing moqt", 400)
		return
	}
	w.Header().Set("WT-Protocol", `"moqt-22"`)
	w.WriteHeader(http.StatusOK)
	peer, err := NewWebTransportAdapter(session, ServerEndpoint, nil)
	if err == nil {
		err = peer.Start(ctx)
	}
	if err == nil {
		err = broker.ServeRelay(ctx, peer)
	}
~~~

`broker` 创建在 Handler 外部，供两个会话共享。每次请求分别检查 WebTransport 会话和 `"moqt-22"` 子协议，返回 200，建立自己的适配器。客户端还要执行 `Start` 和 `WaitReady` 完成 MOQT 层初始化。仅收到 HTTP 成功响应还不能证明已可以订阅。真实部署还需要自己的鉴权策略。

发布会话用 PUBLISH 报告轨道、别名 42 和属性 `0x0e = 55`。订阅会话发送同名 SUBSCRIBE。快照在 `subscribeLive` 中用 `sub.ID` 作下游别名，随 SUBSCRIBE_OK 返回。本例检查下游别名与 42 不同，协议并不要求不同会话上的数字永远不能碰巧相等。

## 从上游数据报到下游数据报

发布者发送 `newest`，位置为 `(2, 3)`。先看中继如何把短别名还原成轨道。

[moqt/relay.go · L135–155](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/relay.go#L135-L155)

~~~go
func (r *relaySession) ingest(alias uint64, objects []Object, subgroup bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	p := r.published[alias]
	// Unknown aliases may be discarded (section 3.1.3.1), e.g. after a
	// subscription was cancelled or before its PUBLISH reached this session.
	if p == nil {
		return nil
	}
	b := r.broker
	b.mu.Lock()
	defer b.mu.Unlock()
	t := b.tracks[p.name.key()]
	if t == nil || t.Alias != p.trackAlias {
		return nil
	}
	for _, o := range objects {
		if _, err := b.publishLocked(p.name, o); err != nil {
			return err
		}
	}
~~~

从当前会话的 `published[42]` 查发布记录，再用完整名称查共享轨道，并核对当前轨道标识。未知别名可以被忽略，不能仅凭数字在另一个发布会话里寻找同名项。匹配之后进入 `publishLocked`。

[moqt/state.go · L181–198](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/state.go#L181-L198)

~~~go
idx, found := slices.BinarySearchFunc(t.Objects, obj.Location, func(o Object, l Location) int { return locationCmp(o.Location, l) })
if found {
	return 0, fmt.Errorf("%w: object location is immutable and already exists", ErrProtocol)
}
if obj.DefaultPriority {
	obj.Priority = 128
	for _, p := range t.Properties {
		if p.Type == 0x0e {
			obj.Priority = uint8(p.Integer)
		}
	}
}
obj = cloneObject(obj)
t.Objects = slices.Insert(t.Objects, idx, obj)
if t.Largest == nil || locationCmp(*t.Largest, obj.Location) < 0 {
	l := obj.Location
	t.Largest = &l
}
~~~

二分查找按位置决定插入点，重复位置会报错。这个对象使用默认优先级，代码先设为 128，再从轨道属性 `0x0e` 读到 55。保留副本并更新最大位置后，中继才继续向符合条件的订阅转发。

[moqt/relay.go · L573–581](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/relay.go#L573-L581)

~~~go
func (s *subgroupSender) write(ctx context.Context, o Object) error {
	o.TrackAlias = s.alias
	if o.Datagram {
		return s.adapter.SendObjectDatagram(o, false)
	}
	key := subgroupKey{o.Location.Group, o.SubgroupID}
	g := s.open[key]
	delta := o.Location.Object
	if g == nil {
~~~

发送前把对象的轨道别名改为订阅响应里的值。数据报分支在这里直接返回，子组则根据组号和子组号寻找对应的流。于是收到相同载荷还不够，接收方必须能按自己协商的别名解释它。

[moqt/native_test.go · L119–132](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/native_test.go#L119-L132)

~~~go
alias := subscribe.Fields.TrackAlias
if alias == pf.TrackAlias {
	t.Fatal("expected downstream alias assignment")
}
if subscribe.Fields.RequestID != 0 || publish.Fields.RequestID != 0 {
	t.Fatal("new sessions must start at request ID zero")
}
if err = pub.SendObjectDatagram(Object{TrackAlias: 42, Location: Location{Group: 2, Object: 3}, Payload: []byte("newest")}, true); err != nil {
	t.Fatal(err)
}
datagram, err := sub.ReceiveObjectDatagram(ctx)
if err != nil || datagram.TrackAlias != alias || datagram.Priority != 55 || string(datagram.Payload) != "newest" {
	t.Fatalf("datagram=%+v err=%v", datagram, err)
}
~~~

先确认两次请求 ID 都为零，再同时核对别名、优先级和 `newest` 内容。若把上游包原样转给下游，即使正文正确，别名断言也会失败。

## 迟到的第 1 组应该排在哪里

接着测试用子组流发送第 1 组。第一个对象的 ID 增量 5 给出起点 5，第二个增量 2 表示跳过两个编号，所以得到 `5 + 1 + 2 = 8`。这两个对象会插到第 2 组之前，最大位置仍是 `(2, 3)`。

[moqt/native_test.go · L152–167](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/native_test.go#L152-L167)

~~~go
results := make(chan error, 8)
for i := 0; i < 8; i++ {
	go func() {
		desc := i%2 == 1
		response, got, e := sub.Fetch(ctx, name, Location{}, &Location{Group: 10}, desc)
		if e == nil && (response.EndLocation != (Location{Group: 2, Object: 3}) || len(got) != 3 || got[0].Datagram != desc || got[2].Datagram == desc) {
			e = ErrMalformed
		}
		results <- e
	}()
}
for i := 0; i < 8; i++ {
	if err := <-results; err != nil {
		t.Fatal(err)
	}
}
~~~

八个并发 FETCH 交替使用两种组顺序。每次都要求返回三个对象，并核对响应的结束位置。降序时第一项来自第 2 组，是数据报对象，升序时它在末尾。这里的标记说明对象原来的传送形式，FETCH 可以通过流取回缓存的数据报对象。

本页演示一条 LQUIC 连接上的两个原生 WebTransport 会话和内存中继。不能由此推断有持久存储或已实现直接的 `moqt://` 入口。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestNativeWebTransportRelay`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/native_test.go#L22)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestNativeWebTransportRelay$' ./moqt
~~~

**核对依据**　[moq-transport-22](https://www.ietf.org/archive/id/draft-ietf-moq-transport-22.html) · [moqt/README.md](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/README.md) · [moqt/doc.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/doc.go) · [moqt/native_test.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/moqt/native_test.go)

刚才的 FETCH 断言依赖结束位置字段。[对照 draft-23](./status)，看看升级时除了替换子协议字符串，还要修改哪些编解码分支和测试。
