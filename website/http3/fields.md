# 从 Go 请求到 HTTP/3 伪头字段

[控制流](./control)通告了对端能接受的压缩能力。在真的压缩之前，先暂停在 Go 的 `http.Request` 和 HTTP/3 的 HEADERS 帧之间。应用要提交一个表单，目标是 `https://example.org/submit`。如果没有 HTTP/1.1 那样的请求行，服务端从哪里读出方法和目标？

## 追踪一个 POST 的四个值

普通请求把方法、方案、目标主机和路径分别放进以冒号开头的伪头字段。它们和普通字段共用同一个字段段，伪头字段必须排在普通字段之前。下面的顺序对应快照构造器，协议没有要求这四个伪头字段彼此必须按这一顺序排列。

<AppFigure kind="fields" />

若地址改为 `https://example.org/submit?draft=1#preview`，`:path` 应变为 `/submit?draft=1`。查询串是请求目标的一部分，片段 `#preview` 留在客户端。假设正文前几个字节恰好也是 `POST`，它们仍放进 DATA，服务端不会拿正文重新决定方法。

## 请求主机与连接地址分别从哪里取

[http3/http3.go · L587–599](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L587-L599)

~~~go
authority := req.Host
if authority == "" {
	authority = req.URL.Host
}
authority, err := httpguts.PunycodeHostPort(authority)
method := req.Method
if method == "" {
	method = http.MethodGet
}
if err != nil || !validAuthority(authority) || !httpguts.ValidHeaderFieldName(method) {
	return nil, errors.New("http3: invalid authority or method")
}
path := req.URL.RequestURI()
~~~

`req.Host` 非空时优先用它构造 `:authority`，否则用 `req.URL.Host`。路径取自 `RequestURI()`，方法为空时取 GET。要区分这里的 HTTP 目标与[客户端连接池](./client)用于查找连接的 URL 主机。手动修改 `req.Header["Host"]` 也不能替代专门的 `req.Host` 字段。

[http3/http3.go · L616–630](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L616-L630)

~~~go
fields := make([]qpack.HeaderField, 4, 5+len(req.Header))
fields[0] = qpack.HeaderField{Name: ":method", Value: method}
fields[1] = qpack.HeaderField{Name: ":scheme", Value: "https"}
fields[2] = qpack.HeaderField{Name: ":authority", Value: authority}
fields[3] = qpack.HeaderField{Name: ":path", Value: path}
if method == http.MethodConnect {
	if protocol == "" {
		if !validConnectAuthority(authority) {
			return nil, errors.New("http3: CONNECT authority must include host and port")
		}
		fields = []qpack.HeaderField{{Name: ":method", Value: method}, {Name: ":authority", Value: authority}}
	} else {
		fields = append(fields, qpack.HeaderField{Name: ":protocol", Value: protocol})
	}
}
~~~

前五行创建有序的字段列表。对普通 POST，到这里已经能填满四项，后面才追加普通字段。这里还藏着另一个入口。普通 CONNECT 只发送方法和含端口的目标，扩展 CONNECT 则保留四项并追加 `:protocol`。后面的 [WebTransport](../frontier/webtransport) 用的就是后一种请求。

## 接收方为什么不能一开始就转成 map

若先按字段名分组，`:method, cookie, :path` 和 `:method, :path, cookie` 可能得到同一份映射，前一种非法顺序就丢失了。因此解压后还要按原始顺序逐项检查。

[http3/http3.go · L705–721](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L705-L721)

~~~go
func decodeRequest(fields []qpack.HeaderField) (*http.Request, error) {
	values := make(map[string][]string)
	regularSeen := false
	for _, f := range fields {
		if !validValue(f.Value) {
			return nil, errors.New("http3: invalid request field value")
		}
		if strings.HasPrefix(f.Name, ":") {
			if regularSeen {
				return nil, errors.New("http3: pseudo-header after regular header")
			}
			if _, exists := values[f.Name]; exists {
				return nil, fmt.Errorf("http3: duplicate pseudo-header %q", f.Name)
			}
		} else {
			regularSeen = true
			if isForbiddenHeader(f.Name) && !(f.Name == "te" && isTrailersTE(f.Value)) {
~~~

看到首个普通字段就置位 `regularSeen`。其后再遇到任何伪头字段都会失败。第二个 `:method` 即使值和第一个相同，也会因已有记录而失败。成功解压只证明收到了可还原的字段，不代表它们已经构成合法 HTTP 消息。

## 两个 Cookie 能不能合并

下面测试从接收端切入。为了覆盖兼容分支，它特意省略 `:authority`，改用普通 `host`。这与前面发送端生成的标准示例有一点差异。

[http3/http3.go · L730–739](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/http3.go#L730-L739)

~~~go
method, scheme, authority, path := first(values, ":method"), first(values, ":scheme"), first(values, ":authority"), first(values, ":path")
if _, present := values[":authority"]; !present {
	if method == http.MethodConnect {
		return nil, errors.New("http3: CONNECT requires :authority")
	}
	authority = first(values, "host")
}
if cookies := values["cookie"]; len(cookies) > 1 {
	values["cookie"] = []string{strings.Join(cookies, "; ")}
}
~~~

非 CONNECT 请求在缺少 `:authority` 时可以从 `host` 得到目标。两行 `cookie` 以分号和空格连接。不能把对 Cookie 的合并规则照搬到别的字段。

[http3/fields_test.go · L84–95](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/http3/fields_test.go#L84-L95)

~~~go
	fields := section(":method", "GET", ":authority", "example.org", ":scheme", "https", ":path", "/")
	if _, err := decodeRequest(append(fields, section(suffix...)...)); err == nil {
		t.Errorf("accepted %q", suffix)
	}
}
req, err := decodeRequest(section(":method", "POST", ":scheme", "HTTPS", ":path", "/submit",
	"host", "example.org", "te", "Trailers", "cookie", "a=1", "cookie", "b=2",
	"content-length", "20", "content-length", "20", "trailer", "X-A, \tX-B"))
if err != nil || req.Host != "example.org" || req.URL.Scheme != "https" || req.Header.Get("Cookie") != "a=1; b=2" ||
	req.ContentLength != 20 || len(req.Header.Values("Content-Length")) != 1 || len(req.Trailer) != 2 {
	t.Fatalf("decode request %+v: %v", req, err)
}
~~~

测试前半把各种非法后缀附到一个合法 GET 后，要求逐个拒绝。后半要求一个 POST 恢复出主机 `example.org`、小写 `https`、合并后的 Cookie、一个值为 20 的 Content-Length 和两个待收尾部字段。这里相同的两份长度被归一化，冲突长度则在前半被拒绝。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)中运行。可在 `decodeRequest` 的 `regularSeen` 判断处观察非法样例，再看合法请求如何还原。

~~~sh
go test -count=1 -v -run '^TestRequestFieldSemantics$' ./http3
~~~

**核对依据**　[RFC 9114 §4.3.1](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.3.1) · [RFC 9114 §4.1.2](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.1.2) · [RFC 9114 §4.5](https://www.rfc-editor.org/rfc/rfc9114.html#section-4.5) · [RFC 9220 §3](https://www.rfc-editor.org/rfc/rfc9220.html#section-3)

若表单连续提交十次，主机与路径反复出现。[QPACK](./qpack) 如何只传索引，又让先到的请求知道自己还缺哪些表项？
