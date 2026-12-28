# 打开一张网页，为什么发出五个请求？

[上一节](./why)的计时在第一个响应字节到达时就停了。假如它是 HTML 的开头，浏览器还得读完页面里引用的资源，才能显示完整内容。下面用 LQUIC 仓库的 Chrome 测试，把那个时间点之后发生的事展开。

<BasicFigure kind="page" />

## 先区分请求、连接与流

想象一个只包含四行 `<script defer src="…">` 的页面。浏览器先向 `/` 发一个 GET，得到 HTML 后发现还需要 `/0.js` 到 `/3.js`。假设请求成功、不用缓存、不重定向，且不计其他请求，这五次请求分别有自己的路径、响应头和响应体。

- **请求**是一次 HTTP 交互的发起。五个 URL 对应本例中的五次 GET。
- **连接**让双方共享已建立的通信状态，包括密钥和传输参数。一条已建立的连接可以承载多次请求。
- **流**给每次交互一组独立的有序字节。HTTP/3 中一个普通请求与它的响应共用一条双向 QUIC 流，两个方向分别编号。

如果这五次请求都在同一条 HTTP/3 连接上完成，浏览器会为它们发起五条请求流。连接内还会有控制流等其他用途的流。仅凭五个请求，无法推出网络上经手了几个数据包。

## 在 LQUIC 的测试里找到这五个地址

服务端先检查协商的应用协议、HTTP 主版本和请求方法。这样可以排除测试实际用 HTTP/1.1 取回内容的可能。接着服务端把每个见过的路径记作一个键。

[http3/chrome_test.go · L79–88](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/chrome_test.go#L79-L88)

~~~go
srv := NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || r.TLS.NegotiatedProtocol != alpnH3 || r.ProtoMajor != 3 || r.Method != "GET" || r.Host != addr {
		http.Error(w, "invalid browser request", 400)
		return
	}
	mu.Lock()
	peers[r.RemoteAddr] = true
	paths[r.URL.Path] = true
	mu.Unlock()
	w.Header().Set("Cache-Control", "no-store")
~~~

读下一段时，试着数一数循环中的每次写入。它们都发生在同一份 HTML 响应里。客户端读到这些地址，才会向服务器发出后续脚本请求。

[http3/chrome_test.go · L89–103](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/chrome_test.go#L89-L103)

~~~go
if r.URL.Path == "/" {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = io.WriteString(w, `<!doctype html><link rel="icon" href="data:,"><main id="result"></main>`)
	for i := range 4 {
		_, _ = fmt.Fprintf(w, `<script defer src="/%d.js"></script>`, i)
	}
	return
}
for i := range 4 {
	if r.URL.Path == fmt.Sprintf("/%d.js", i) {
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = fmt.Fprintf(w, `document.getElementById("result").textContent += "ok%d";`, i)
		return
	}
}
~~~

脚本会往页面的同一个位置追加文字。最终顺序是 `ok0ok1ok2ok3`。这里的外部经典脚本带 `defer`，因而可以并行下载、按文档顺序执行。即便先拿到了 `3.js`，也不能靠屏幕上的字符顺序反推哪个网络包先到。

## 有哪些证据，哪些仍待验证

[http3/chrome_test.go · L118–126](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/chrome_test.go#L118-L126)

~~~go
t.Logf("requests=%v client addresses=%d", paths, len(peers))
if err != nil || !strings.Contains(string(output), `<main id="result">ok0ok1ok2ok3</main>`) || len(peers) != 1 || !paths["/"] {
	t.Fatalf("browser HTTP/3 failed: %v\n%.1500s", err, output)
}
for i := range 4 {
	if !paths[fmt.Sprintf("/%d.js", i)] {
		t.Fatalf("missing script %d", i)
	}
}
~~~

测试检查页面输出、四个脚本、首页路径和客户端地址数。我在教学快照中运行时看到了下面这一行。

~~~text
requests=map[/:true /0.js:true /1.js:true /2.js:true /3.js:true] client addresses=1
~~~

这里的 map 只保留不同路径。同一路径被请求两次也只会出现一个键。一个客户端地址也不能直接证明只有一条 QUIC 连接，若想证明连接复用，还要跟踪连接对象或日志。后续的[请求取消与复用](../http3/cancel)会进一步验证。

::: details 在 macOS 复现实验
先按[练习环境说明](./why#第一次运行-lquic)准备固定快照。在其根目录执行以下命令，浏览器路径按实际安装位置调整。

~~~sh
LQUIC_CHROME="/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
  go test -count=1 -v -run '^TestChromeHTTP3$' ./http3
~~~

测试使用临时浏览器目录和回环服务，强制使用 QUIC，单独信任测试证书的公钥。它没有覆盖公网证书和 Alt-Svc 自动发现。没有设置环境变量时，用例会跳过。
:::

## 从请求路径走到字节偏移

现在只看一个脚本。开头四个字节在路上耽搁，末尾四个字节先到。程序能先从末尾开始读吗？下一节把脚本缩成 [ABCDEFGH 八个字节](./bytes)，直接移动读取位置。

[HTTP/3 的请求与响应 · RFC 9114 §4.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1) · [HTML 脚本元素的处理规则](https://html.spec.whatwg.org/multipage/scripting.html#the-script-element)
