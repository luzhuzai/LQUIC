# QUIC-LB 如何把新 CID 路由回原后端

在[弱网测试](../performance/weak)里，丢失的数据可以从发送记录找到。若后续包先被送到了错误服务器，连恢复记录都找不到。这一课先解决网络入口的路由问题。

服务器 A 和 B 共享一个 UDP 入口。客户端从 Wi-Fi 切到蜂窝网络后，源地址和端口都变了。若入口重新按五元组分配，包可能到达没有这条连接状态的 B。QUIC-LB 的思路是让服务端给客户端签发一批**外观不同，却能解出同一服务器标识**的 CID，入口由此找到 A。

## 从哪个包开始能认出 A

1. 首次 Initial 的目标 CID 通常由客户端选择。它还没见过 A，入口可能需要另选后端。
2. 如果服务器发送 Retry，客户端在下一个 Initial 中用 Retry 的源 CID 作目标。这个 CID 就可以指向 A。
3. 客户端收到服务器 Initial 后，后续发送会使用服务器提供的目标标识。之后还可用 NEW_CONNECTION_ID 提供的新标识轮换。入口要能把仍有效的各个值映射回 A。

路由到 A 只是第一层。A 还要根据具体 CID 找到连接、验证包保护，并按 QUIC 规则验证路径。解出服务器编号既不证明包来自原客户端，也不能把已有的连接状态复制到 B。

## 手算一个可路由 CID

本页按 draft-22 和快照中采用的自描述长度格式讲。首字节高三位标识配置，低五位给出后面部分的长度。取配置 0、三字节服务器标识 `31 44 1a`、四字节 nonce `9c 69 c2 75`。首字节为 `(0 << 5) | 7 = 07`，总长八字节。若改为八字节 nonce，总长就变为十二字节。

[routingcid/codec.go · L42–54](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/routingcid/codec.go#L42-L54)

~~~go
func New(config Config) (*Generator, error) {
	if len(config.ServerID) < 1 || config.NonceLen < 4 || config.NonceLen > 18 ||
		len(config.ServerID)+config.NonceLen > 19 || config.ConfigID > 6 ||
		(len(config.Key) != 0 && len(config.Key) != 16) {
		return nil, ErrInvalidConfig
	}
	return &Generator{
		serverID: append([]byte(nil), config.ServerID...),
		key:      append([]byte(nil), config.Key...),
		nonceLen: config.NonceLen,
		configID: config.ConfigID,
		length:   1 + len(config.ServerID) + config.NonceLen,
	}, nil
~~~

构造函数限制服务器标识非空、nonce 至少四字节，两者合计至多 19 字节。再加首字节正好符合 QUIC v1 的 CID 长度上限。这里还检查配置编号及密钥长度。入口与后端需要共享这些解释规则，单凭 `07` 无法知道七个字节里有几个属于服务器标识。

[routingcid/codec.go · L61–76](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/routingcid/codec.go#L61-L76)

~~~go
func (g *Generator) GenerateConnectionID() ([]byte, error) {
	plain := make([]byte, len(g.serverID)+g.nonceLen)
	copy(plain, g.serverID)
	if _, err := io.ReadFull(rand.Reader, plain[len(g.serverID):]); err != nil {
		return nil, fmt.Errorf("routingcid: generate nonce: %w", err)
	}
	out := make([]byte, g.length)
	out[0] = g.configID<<5 | byte(len(plain)) // self-describing length
	if len(g.key) == 0 {
		copy(out[1:], plain)
	} else {
		block, _ := aes.NewCipher(g.key)
		ciphertext := encrypt(block, plain)
		copy(out[1:], ciphertext)
	}
	return out, nil
~~~

生成时先复制固定的服务器标识，再从随机源填充剩余部分。首字节单独写入，后续内容根据配置选择原样复制或加密。固定向量的 nonce 是为复算准备，实际生成的 CID 不应期待每次都是下面这一个值。

## 固定向量为什么要分两步测

[routingcid/codec_test.go · L11–33](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/routingcid/codec_test.go#L11-L33)

~~~go
func TestDraft22FourPassVector(t *testing.T) {
	key, _ := hex.DecodeString("fdf726a9893ec05c0632d3956680baf0")
	sid, _ := hex.DecodeString("31441a")
	g, err := New(Config{ServerID: sid, Key: key, NonceLen: 4})
	if err != nil {
		t.Fatal(err)
	}
	plain := []byte{0x31, 0x44, 0x1a, 0x9c, 0x69, 0xc2, 0x75}
	got := encrypt(mustBlock(t, key), plain)
	if want := "67947d29be054a"; hex.EncodeToString(got) != want {
		t.Fatalf("encrypt() = %s, want %s", hex.EncodeToString(got), want)
	}
	cid, err := g.GenerateConnectionID()
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := Decode(cid, 0, len(sid), 4, key)
	if err != nil || string(decoded) != string(sid) {
		t.Fatalf("Decode() = %x, %v; want %x", decoded, err, sid)
	}
	if gotCID := hex.EncodeToString(cid); len(gotCID) != 16 || gotCID[:2] != "07" {
		t.Fatalf("generated CID = %s; expected self-described 8-byte CID", gotCID)
	}
~~~

第一步用草案指定的输入和密钥直接验证七字节加密结果 `67 94 7d 29 be 05 4a`。加上首字节就是 `07 67 94 7d 29 be 05 4a`。固定结果可以排除编码和解码同时犯同一错误又恰好相互抵消的情况。

第二步调用真实生成器，断言解出的服务器标识仍等于 `31 44 1a`，并检查十六个十六进制字符和 `07` 前缀。`Decode` 会核对长度和配置编号，按给定配置恢复前段标识。配置轮换期间要让入口保留仍在用的旧配置，否则客户端拿着旧 CID 也可能找错后端。

## 在一条连接上换五次 CID

~~~sh
go run ./examples/quic-lb
~~~

回环演示使用另一组参数，服务器标识 `01`，配置编号 1，nonce 长 15。因此首字节应为 `0x30`，后面正好 16 字节，进入单个 AES 分组的分支。上面七字节的向量走四轮分支，不能套用同一组期望输出。下图截取一次实测输出的首尾字节。密钥和 nonce 都会重新生成，运行时只需对照首字节和解出的服务器标识。

<AppFigure kind="lb" />

[examples/quic-lb/server.go · L103–115](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/quic-lb/server.go#L103-L115)

~~~go
seen := make(map[string]bool)
check := func(stage string, cid []byte) error {
	id, err := routingcid.Decode(cid, config.ConfigID, len(config.ServerID), config.NonceLen, config.Key)
	if err != nil {
		return fmt.Errorf("%s CID: %w", stage, err)
	}
	if !bytes.Equal(id, config.ServerID) || seen[string(cid)] {
		return fmt.Errorf("misrouted or reused %s CID", stage)
	}
	seen[string(cid)] = true
	log.Printf("%s CID %x routes to server %x", stage, cid, id)
	return nil
}
~~~

`check` 同时要求“解出的编号相同”和“完整 CID 从未出现过”。程序先检查 Retry，再检查 Initial 和五次轮换，每次业务检查都用原连接做流回显。因此应有七次 CID 检查、六次回显。这个演示能检验端点生成与轮换，没有部署多机负载均衡器，也没有模拟后端故障接管。

## 对照实验

在[课程快照](../basics/why#第一次运行-lquic)根目录运行 [`TestDraft22FourPassVector`](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/routingcid/codec_test.go#L11)，用 `-v` 核对实际运行的用例名。

~~~sh
go test -count=1 -v -run '^TestDraft22FourPassVector$' ./routingcid
~~~

**核对依据**　[quic-load-balancers-22](https://www.ietf.org/archive/id/draft-ietf-quic-load-balancers-22.html) · [routingcid/codec.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/routingcid/codec.go) · [examples/quic-lb/server.go](https://github.com/luzhuzai/LQUIC/blob/f22c3da2f6179b71d7d61dfa765c130b24fd5639/examples/quic-lb/server.go)

上面换了多次 CID，却只核验一条业务连接。若 Wi-Fi 和蜂窝路径同时承载这条连接，光知道后端是谁还不足以恢复丢包。看看[多路径 QUIC](./multipath)怎样区分两条路径上相同的包号。
