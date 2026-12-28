// A trace shows directed events. A lane shows adjacent byte ranges or distinct slots.
// Sizes are weights. Mark a cursor as a fraction of the full lane, not of the last cell.
export interface Block { label: string, size: number, tone: string }
export interface Lane { label: string, value: string, blocks: Block[], cursor?: number }
interface Step { title: string, text: string, lanes: Lane[], event?: string, back?: boolean }
interface Scene { title: string, steps: Step[], peers?: [string,string] }

function trace(title: string, peers: [string,string], rows: [string, string, string, boolean?][]): Scene {
  return { title, peers, steps: rows.map(([event, title, text, back]) => ({ event, title, text, back, lanes: [] })) }
}
function map(title: string, steps: Step[]): Scene { return { title, steps } }
function at(title: string, text: string, ...lanes: Lane[]): Step { return { title, text, lanes } }
function cell(label: string, tone = 'on', size = 1): Block { return { label, tone, size } }
function row(label: string, value: string, blocks: Block[], cursor?: number): Lane {
  return { label, value, blocks, cursor }
}
// O = active, A = second series, X = lost or stopped, . = empty, - = consumed
const palette: Record<string,string> = { O: 'on', A: 'alt', X: 'halt', '.': 'empty', '-': 'past' }
function slots(label: string, value: string, labels: string, states: string, cursor?: number) {
  return row(label, value, labels.split(' ').map((s, i) => cell(s, palette[states[i]])), cursor)
}
function meter(label: string, value: string, used: number, total: number, tone = 'on') {
  return row(label, value, [cell('', tone, used), cell('', 'empty', total - used)], used / total)
}
const eight = 'A B C D E F G H'
const pn = '1 2 3 4 5 6'
const first = 'c0 00 00 00 01 08 83 94 c8 f0 3e'
const last = '51 57 08 00 00 44 9e 7b 9a ec 34'
function prefix(title: string, text: string, a: string, b: string, note: string, plain = false) {
  return at(title, text,
    slots('偏移 0 – 10', plain ? '解除头部保护后' : '线上字节', plain ? first.replace('c0', 'c3') : first, a),
    slots('偏移 11 – 21', note, plain ? last.replace('7b 9a ec 34', '00 00 00 02') : last, b))
}
function crypto(title: string, text: string, tones: string[], prefix: number, fed: number) {
  return at(title, text,
    row('各段长度 · B', '共 2050 B', [cell('900', tones[0], 900), cell('900', tones[1], 900), cell('250', tones[2], 250)]),
    meter('连续前缀', prefix + ' B', prefix, 2050, 'alt'),
    meter('本次交给 TLS', fed + ' B', fed, 2050))
}
function read(title: string, text: string, offset: number, used: number, status: string) {
  return at(title, text,
    slots('流 0 · 偏移 4 至 11', '读指针 ' + offset, 'E F G H I J K L', status, (offset-4)/8),
    meter('尚在缓冲', used + ' B', used, 8, 'alt'),
    slots('本次实验已读', offset + ' / 12 B', 'A B C D E F G H I J K L', 'O'.repeat(offset)+'.'.repeat(12-offset)))
}
function stock(title: string, text: string, held: number, a: string, b: string) {
  return at(title, text,
    row('跨流预算', held + ' / 64 B', [cell('原有 39', 'alt', 39), cell(held > 39 ? 'A 13' : '', held > 39 ? 'on' : 'empty', 13), cell('12', 'empty', 12)], held/64),
    row('各自尝试增加 13 B', '剩余 ' + (64 - held) + ' B', [cell('流 A · ' + a, a === '成功' ? 'on' : 'past'), cell('流 B · ' + b, b === '不足' ? 'halt' : 'alt')]))
}
function segment(title: string, text: string, lengths: number[], cuts: number[], summary: string) {
  return at(title, text,
    row('应用交给 UDP 的长度', '共 3200 B', lengths.map((n, i) => cell(String(n), ['on','alt','on'][i], n))),
    row('若统一按首段切分', '每段 ' + lengths[0] + ' B', cuts.map((n, i) => cell(String(n), n === lengths[i] ? ['on','alt','on'][i] : 'halt', n))),
    row('本批接纳的前缀', summary, lengths.map((n, i) => cell(String(n), i === 0 || (lengths[i] <= lengths[0] && lengths[i-1] === lengths[0]) ? 'on' : 'empty', n))))
}
function pace(t: number) {
  const budget = 450 + 150*t
  return at(t + ' ms · ' + (t === 5 ? '达到发送时刻' : '距下一包还差 ' + (1200-budget) + ' B'),
    t === 5 ? '恰好达到截止时间，节奏检查通过。窗口和路径限制仍需重查。'
      : '窗口还有 2400 字节。令牌按 150 B/ms 增长，下一包需要 1200 字节。此图推算余额，不触发真实发包。',
    meter('可用窗口', '2400 / 12000 B', 2400, 12000, 'alt'),
    meter('下一包的令牌', budget + ' / 1200 B', budget, 1200),
    slots('时间轴', '毫秒', '0 1 2 3 4 5', '-'.repeat(t)+'O'+'.'.repeat(5-t)))
}
function compare(size: number, l: number, q: number, ratio: string) {
  return at(size + ' KiB 回显 · ' + (l>q ? 'LQUIC 请求率较高' : 'quic-go 请求率较高'),
    '每列为该组中位数，条长相对于本组更高值。配对比 ' + ratio + ' 来自逐轮相除后的中位数。跨组比较请看数值。',
    meter('LQUIC', l.toLocaleString('en-US') + ' 请求/秒', l, Math.max(l,q)),
    meter('quic-go', q.toLocaleString('en-US') + ' 请求/秒', q, Math.max(l,q),'alt'),
    row('10 个配对轮次', '中位比 ' + ratio, [cell('并发 16','past'), cell('预热 10 s','past'), cell('计量 60 s','alt')]))
}

export const scenes: Record<string, Scene> = {
  architecture: trace('一次 pump 如何让两端都前进', ['客户端', '服务端'], [
    ['① OnTimer', '检查客户端时钟', '即使没有收到新数据，超时事件也可能使输出队列增加一份数据报。'],
    ['② Drain → Handle', '取出并转交', '从客户端取出数据报，调用服务端 HandleDatagram。测试直接传递字节，无需 UDP 套接字。'],
    ['③ OnTimer', '交换两端的角色', '这次检查服务端的定时器。上一步已经排队的回复仍要等人取出。', true],
    ['④ Drain → Handle', '让响应回到客户端', '把服务端的输出交给客户端。两个方向这一轮都没输出时，测试才停止 pump。', true],
  ]),
  endpoints: trace('两个回显共用一条连接', ['客户端', '服务端'], [
    ['握手 · localhost','连接到实际端口','服务端先监听 127.0.0.1:0。客户端拨系统分配的端口，用 localhost 核验证书。'],
    ['DATAGRAM · telemetry','先发遥测消息','这是一条有边界的消息。示例主动等待回复，再执行后面的可靠流写入。'],
    ['echo: telemetry','检验第一条回显','若这次响应没到，客户端会停在 ReceiveDatagram，下面的流也就还没打开。',true],
    ['STREAM · 正文 + FIN','关闭写入方向','客户端写完后 Close。这里按应用事件绘制，FIN 可以跟随数据或另发。'],
    ['双向流 · 回显结束','继续读反方向','服务端边读边回写，读到 EOF 后可以结束回显。客户端关闭写入后仍能读取返回字节。',true]
  ]),
  udp: map('GH 在哪一块内存里？', [
    at('按目标 CID 查连接','先看 0x41 和后续 8 字节 CID。此时载荷仍是密文，不能用它更新流状态。',
      row('UDP 输入','按字段示意',[cell('41'),cell('DCID × 8','alt',2),cell('受保护载荷','past',3)]),
      slots('流 0 · 重组块开头','已读 4 B',eight,'----....',.5)),
    at('成功认证后借用明文','帧视图借用解密缓冲中的 GH。流缓冲尚未取得这两个字节。',
      row('明文区','STREAM 帧',[cell('流 0','past'),cell('偏移 6','past'),cell('G'),cell('H')]),
      slots('流 0 · 重组块开头','等待复制',eight,'----....',.5)),
    at('复制到块内位置 6 和 7','UDP 输入可以归还，明文缓冲也能复用。流层还持有 GH，读指针仍等偏移 4。',
      row('外层缓冲','已可复用',[cell('UDP','past'),cell('明文','past')]),
      slots('流 0 · 重组块开头','缺少 EF',eight,'----..OO',.5))
  ]),
  parse: map('沿着 Initial 前 22 字节移动', [
    prefix('版本号在最前面','先取首字节及版本 1。下个位置 5 是目标 CID 的长度字段。','OOOOO------','-----------','接着读 CID'),
    prefix('CID 横跨两行','08 表示随后有 8 个 CID 字节。偏移 14、15 的两个 00 表示来源 CID 和令牌都为空。','-----OOOOOO','OOOAA------','下一个偏移 16'),
    prefix('读出包长','44 9e 去掉长度前缀得到 1182。包号从 18 开始，包的结束位置为 18 + 1182 = 1200。','-----------','-----OO----','Length = 1182'),
    prefix('还原四字节包号','从偏移 22 取头部保护样本。去掩码后首字节 c3 表明包号占 4 字节，值为 2。载荷仍须认证。','O----------','-------OOOO','PN = 2',true)
  ]),
  connect: trace('带 Retry 的建连路线', ['客户端','服务端'], [
    ['Initial · DCID = D','客户端先选 D','服务端在本例要求验证地址，先回应 Retry。'],
    ['Retry · SCID = R','服务端发出令牌','R 是 Retry 的来源 CID。令牌用于地址验证，服务器身份仍需靠 TLS。',true],
    ['Initial · 目标 R + 令牌','保留 D，改用 R','新的目标 CID 改变 Initial 保护材料。最初的 D 仍用于校验传输参数。'],
    ['Initial · SCID = S','继续握手','服务端选择 S。本次交互需要区分 D、R 和 S。交给 Accept 后还要独立检查握手状态。',true]
  ]),
  handshake: map('2050 字节如何越过一个缺口', [
    crypto('切为三段','前两段各 900 字节，最后 250 字节从偏移 1800 开始。虚线框表示尚未到达。',['empty','empty','empty'],0,0),
    crypto('中间段先到','接收方缓存了 900 字节，偏移 0 仍为空。此轮没有可交付给 TLS 的新字节。',['empty','on','empty'],0,0),
    crypto('开头补齐','接收端可以一次交出两段。虽然本轮只来了 900 字节，TLS 能得到 1800 字节。',['on','on','empty'],1800,1800),
    crypto('末段到达','前 1800 字节早已交付，这次只把尾部的 250 字节交给 TLS。',['past','past','on'],2050,250)
  ]),
  opening: map('一份流名额如何从 A 转给 B', [
    at('两人等待','服务端开单向流，当前上限 0。两次调用都进入等待队列。',
      slots('等待顺序','上限 0','A B','AA'),slots('单向流 ID','已开 0','3 7 11 15','....')),
    at('先预留给 A','上限调到 1。通知 A 时先记一份预留，B 仍在等待。还没有消耗 ID。',
      row('上限 1','预留 1',[cell('A · 已通知'),cell('B · 等待','alt')]),slots('单向流 ID','已开 0','3 7 11 15','....')),
    at('取消 A','A 收回自己的预留并唤醒 B。无需再收到一次上限更新。',
      row('上限 1','预留 1',[cell('A · 取消','halt'),cell('B · 已通知')]),slots('单向流 ID','已开 0','3 7 11 15','....')),
    at('B 取得编号 3','编号步长为 4，下一条是 7，还需等新的名额。',
      row('上限 1','预留 0',[cell('A · 取消','past'),cell('B · 成功')]),slots('单向流 ID','已开 1','3 7 11 15','O...'))
  ]),
  queue: map('把 EFGH 放进流 0', [
    at('第一次写入前','旧偏移为 4，流上限为 6。在连接额度充足时也只能接纳两个新字节。', slots('偏移 0 至 7','可新增 EF',eight,'----AA..',.5),slots('本轮待接纳','尚未写入','E F G H','....')),
    at('推进到 6，暂缓 FIN','若现在把结束标志附在 EF 后面，最终大小就被锁定为 6，后面的 GH 无法再发送。', slots('偏移 0 至 7','已接受至 6',eight,'----OO..',.75),slots('本轮待接纳','还剩 GH','E F G H','--AA')),
    at('上限增至 8','第二次从偏移 6 接纳 GH。整段已经接受，此时才可以声明最终大小为 8。', slots('偏移 0 至 7','最终大小 8',eight,'----OOOO',1),row('待发字节','FIN = 1',[cell('E'),cell('F'),cell('G'),cell('H'),cell('FIN','alt')]))
  ]),
  packing: map('同一帧 STREAM，两个发送机会', [
    at('准备合包','握手已确认。data 与 FIN 合并为一个 STREAM 帧，另外还有一份待发确认。',
      row('待发内容','ACK 已到期',[cell('ACK','alt'),cell('data + FIN','on',2)]),
      row('已排到输出','0 份',[cell('空','empty')]), row('可恢复的帧','0 帧',[cell('空','empty')])),
    at('窗口为 0','合包需要拥塞额度。纯 ACK 可以单独发出，队列里仍然保留 STREAM。',
      row('待发内容','剩 1 帧',[cell('data + FIN')]),
      row('已排到输出','1 份',[cell('① ACK','alt')]), row('可恢复的帧','0 帧',[cell('空','empty')])),
    at('窗口恢复到 12000','再安排一次确认。这次装进同一个包，恢复记录只持有带 FIN 的 STREAM。',
      row('待发内容','已排空',[cell('空','empty')]),
      row('已排到输出','2 份',[cell('① ACK','alt'),cell('② ACK + STREAM','on',2)]), row('可恢复的帧','1 帧',[cell('data + FIN')]))
  ]),
  ack: map('对照包号和两端的记录', [
    at('接收方先看到两个区间','到 80 ms 只确认 1、2、4、5。区间按上界从大到小排列，高区间写在前面。',
      slots('接收端 · PN','[4,5]  [1,2]',pn,'AA.OO.'), slots('发送端 · 尚在途','ACK 尚未处理',pn,'OOOOOO')),
    at('发送方先扫描低区间','发送历史按包号升序，所以从区间数组的末尾开始。先移除 PN 1、2 对应的在途量。',
      slots('接收端 · PN','先取 [1,2]',pn,'OO.--.'),slots('发送端 · 尚在途','移除 1、2',pn,'--OOOO',2/6)),
    at('跨过缺口','PN 3 不属于任何确认区间，PN 6 超过已确认上界。灰色的记录已确认，3 和 6 暂时保留。',
      slots('接收端 · PN','再取 [4,5]',pn,'--.OO.'),slots('发送端 · 尚在途','剩 3、6',pn,'--O--O',5/6)),
    at('若 3 此时到达接收端','3 接上了两侧，合成区间 [1,5]。在新的 ACK 抵达或判丢之前，发送端的记录没有自动变化。',
      slots('接收端 · PN','合为 [1,5]',pn,'OOOOO.'),slots('发送端 · 尚在途','剩 3、6',pn,'--O--O'))
  ]),
  reassembly: map('每次最多读 3 字节', [
    read('已有 GH、IJ、KL','已交付 ABCD。接收块里有 6 字节，读指针停在 E 前，无法向前读。',4,6,'..AAAAAA'),
    read('PN 7 带来 EF','缺口消失，8 字节连续可读。接收操作本身没有移动应用的读指针。',4,8,'OOAAAAAA'),
    read('读出 EFG','读操作跨过了 EF 和 GH 两帧的边界。旧包中的 EF 若此时迟到，会被整个裁掉。',7,5,'---AAAAA'),
    read('再读 HIJ','从偏移 7 继续。只剩下 KL，内存计数还保留两个字节。',10,2,'------AA'),
    read('最后读 KL','只有 2 字节可取，读指针到 12。若未见 FIN，还不能宣告 EOF。',12,0,'--------')
  ]),
  timers: map('90 ms 唤醒前后的在途包', [80,89,90].map(ms => at(
    ms === 80 ? '80 ms · 记录闹钟' : ms === 89 ? '89 ms · 尚差 1 ms' : '90 ms · 判丢后重排',
    ms === 80 ? 'ACK 覆盖到 5，PN 3 仍在。80 ms 的 RTT 样本给出 90 ms 时间阈值。' :
      ms === 89 ? '即使现在被其他事件唤醒，时间阈值也未达到。此例没有新的 ACK。' :
      'PN 3 离开在途集合，PN 7 携带同样的 EF 入列。两包合计仍为 48 B，没有发送 PTO 探测。',
    meter('从发送开始计时', ms + ' / 90 ms', ms, 90),
    slots('在途包号','48 B','1 2 3 4 5 6 7',ms === 90 ? '--X--AO' : '--O--A.'),
    row('仍在途的流字节','每包 24 B',ms === 90 ? [cell('6 · KL','alt'),cell('7 · EF')] : [cell('3 · EF'),cell('6 · KL','alt')])))),
  concurrency: map('两次原子预留，谁得到最后的 13 B',[
    stock('两条流都读到 39','两个调用都需要 13 字节。它们单独计算时剩余容量都够。',39,'检查','检查'),
    stock('A 先提交','A 将 39 原子更新为 52。B 的比较交换仍期望 39，提交不会成功。',52,'成功','冲突'),
    stock('B 重读总量','B 重新计算只剩 12 字节，拒绝这次预留。若两端都直接加 13，就会超过上限 1 字节。',52,'成功','不足'),
    stock('A 归还','假设 A 已消费刚才的 13 字节，B 再发起一次申请就有机会成功。',39,'归还','重试')
  ]),
  offloads: map('移动 800 字节的短段',[
    segment('短段在末尾','统一按 1200 字节分段，最后只剩 800 字节。可以整批提交。',[1200,1200,800],[1200,1200,800],'3 段 · 3200 B'),
    segment('短段在中间','若强行拼成一批，第二段会带走第三段的前 400 字节。实际只取前两段。',[1200,800,1200],[1200,1200,800],'2 段 · 2000 B'),
    segment('短段在开头','第一段限定了 800 的段长。第二段已经超出，首段只能单独发送，后两段再尝试成批。',[800,1200,1200],[800,800,800,800],'1 段 · 800 B')
  ]),
  allocation: map('1200 字节里哪些算进了 Seal', [
    at('准备工作在循环外','22 字节头作为关联数据，1162 字节载荷需要加密。上方按字段分组，不代表比例。',
      row('基准输入','按字段示意',[cell('头 22','alt'),cell('明文 1162','on',2)]),
      meter('待加密部分','1162 / 1200 B',1162,1200)),
    at('调用 Seal','返回密文和 16 字节认证标签。返回值的长度与分配器统计的 B/op 是两个量。',
      row('返回切片','按字段示意',[cell('密文 1162','on',2),cell('标签 16','alt')]),
      meter('返回内容','1178 / 1200 B',1178,1200)),
    at('核对实际连接','基准用 1200 字节折算速率。真实连接可先写包头，再把密文和标签追加到同一个目标缓冲。',
      row('完整长度','按字段示意',[cell('头 22','alt'),cell('密文 1162','on',1.6),cell('标签 16','alt')]),
      meter('速率计量单位','1200 / 1200 B',1200,1200))
  ]),
  copy: map('容量 6，为什么不能原地追加', [
    at('同一底层数组','第一段只取 abc，视图长度 3 但容量可达 6。后面的 def 仍在使用中。',
      slots('原数组','相邻内容 def','a b c d e f','OOOAAA'),slots('前缀视图','len = 3','a b c · · ·','OOO...',.5)),
    at('反例 · 直接 append','假设误把容量当作独占权。追加 ghi 时写入同一底层数组，破坏相邻的三个字节。',
      slots('原数组','def 被改写','a b c g h i','OOOXXX'),slots('扩展后的视图','len = 6','a b c g h i','OOOAAA',1)),
    at('回到原输入 · 独立存放','ExtendOwned 对此非池视图另取存储，复制前缀与新增内容。原数组和扩展结果都能通过断言。',
      slots('原数组','保持 abcdef','a b c d e f','OOOAAA'),slots('新数组','独立 abcghi','a b c g h i','OOOOOO',1))
  ]),
  cpu: map('查询次数与历史长度分开看', [10,100,1000,10000].map((n,i) =>
    at('在途记录 ' + n + ' 条','计时前完成建表。没有新 ACK，第一轮未找到待判丢时间，第二轮用已维护的候选时间。数字来自本页 M2 微基准。',
      slots('记录数 · 每档 ×10','已建表','10 100 1000 10000','-'.repeat(i)+'O'+'.'.repeat(3-i)),
      slots('每轮检查的包号空间','至多 3 个','Initial Handshake 应用','AAA'),
      meter('单次查询 · 0 至 40 ns',[34.47,34.51,34.53,34.38][i] + ' ns',[34.47,34.51,34.53,34.38][i],40)))),
  scale: trace('只有 1 个请求名额', ['客户端','服务端'],[
    ['GET /hold','先占满名额','已准入 1，活跃 1。处理函数先刷新响应头，再等待本机的 release 信号。'],
    ['响应头 · 暂不结束','让第二个请求可以发起','第一个 RoundTrip 已返回，但响应正文还未结束。名额仍在占用。',true],
    ['GET /blocked','第二个请求被拒绝','同一连接上再发一条请求。达到上限，拒绝数增加到 1，活跃数没有增加。'],
    ['正文 ok · 释放','读完第一个响应','测试释放服务端，等待活跃请求数回到 0，避免下一次请求与回收过程竞争。',true],
    ['GET /next','再次准入','最后一次请求成功，累计准入为 2。活跃峰值始终是 1。']
  ]),
  algorithms: map('同一轮拥塞，窗口会缩到哪里', [
    at('用同一份输入','设本轮满足减窗条件。前一次窗口为 12000 字节，实际用掉了其中 9600 字节。',meter('原窗口','12000 B',12000,12000),meter('实际在途','9600 B',9600,12000,'alt')),
    at('NewReno','窗口减半，得到 6000 字节。若同一轮再报告恢复起点之前发送的包丢失，不会再次减半。',meter('原窗口','12000 B',12000,12000),meter('NewReno','6000 B',6000,12000,'alt')),
    at('CUBIC','本例先选较小的在途量，再乘 0.7，得到 6720 字节。两种算法使用的计算基数不同。',meter('NewReno','6000 B',6000,12000,'alt'),meter('CUBIC','6720 B',6720,12000)),
    at('若在途量只有 2400','CUBIC 的比例结果变为 1680 字节，触发两个最大数据报的下限。BBR 系列还要读取历史模型，无法用这组数字直接换算。',meter('按比例计算','1680 B',1680,12000,'halt'),meter('应用最低窗口后','2400 B',2400,12000))
  ]),
  pacing: map('窗口不变，令牌随时间增加',[0,1,3,4,5].map(pace)),
  compare: map('本机闭环请求率 · 每组 10 对',[compare(1,43544,44460,'0.977'),compare(64,4703,1889,'2.488')]),
  weak: map('代理如何打乱前十份上行输入', [
    at('启用后才开始计数','只数长度超过 800 字节、首字节最高位为 0 的数据报。此图假设期间没有其他数据报穿插。',
      slots('代理输入','观察序号','1 2 3 4 5 6 7 8 9 10','OOOOOOOOOO'), slots('代理输出','等待转发','· · · · · · · · · ·','..........')),
    at('丢弃第 3 份','第三份直接返回，不调用发送函数。后续两份按原顺序通过。',
      slots('代理输入','3 丢弃','1 2 3 4 5 6 7 8 9 10','OOXOO-----'), slots('代理输出','已发 4 份','1 2 4 5 · · · · · ·','OOOO......')),
    at('暂存第 6 份','收到第 7 份时，先发当前输入，再发之前保存的第 6 份副本。',
      slots('代理输入','6 暂存后释放','1 2 3 4 5 6 7 8 9 10','OOXOOAA---'), slots('代理输出','已发 6 份','1 2 4 5 7 6 · · · ·','OOOOAA....')),
    at('复制第 10 份','额外发送一次，再走公共发送路径。输出数量和输入数量恰好一样，却既有丢失又有重复。',
      slots('代理输入','10 重复','1 2 3 4 5 6 7 8 9 10','OOXOOAAOOA'),slots('代理输出','共发 10 份','1 2 4 5 7 6 8 9 10 10','OOOOAAOOAA'))
  ])
}
