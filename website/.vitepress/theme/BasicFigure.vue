<script setup lang="ts">
import { computed, ref } from 'vue'
import FigurePlayer from './FigurePlayer.vue'

const props = defineProps<{kind: 'time'|'page'|'bytes'|'recovery'|'layers'|'stack'|'versions'|'datagram'}>()
const rtt = ref(80)
const explicit = ref(true)
const diagrams = computed(() => ({
  time: { title:'首次访问，等待从哪一刻开始？', stages:[
    ['两端同时开始','TCP 先发 SYN。QUIC 可以在第一个 Initial 包里带上 TLS ClientHello。'],
    [rtt.value+' ms · QUIC 可发请求','客户端已验证 QUIC 服务端的握手消息。TCP 路径刚收到 SYN-ACK，现在才发 ClientHello。'],
    [2*rtt.value+' ms · 首字节抵达 QUIC 客户端','忽略服务器处理耗时，QUIC 请求已完成一次往返。TCP 路径现在才能发请求。'],
    [3*rtt.value+' ms · 两边都收到首字节','两条路径分别用掉 3 和 2 个 RTT。改一下单次往返时间，看看差距怎样变化。']
  ]},
  page: { title:'一个网页，五个请求', stages:[
    ['先取 HTML','浏览器请求根路径 /。服务端返回的 HTML 引用了四个独立脚本。'],
    ['解析脚本地址','每个 src 都指向单独的资源。这里按文档中的位置编号，编号不表示网络到达次序。'],
    ['发送四个 GET','下方画出四个资源请求。它们可以使用不同的请求流，本图不推断每个传输包的边界。'],
    ['在页面里核对执行结果','这四个外部经典脚本使用 defer。页面最后得到 ok0ok1ok2ok3，执行顺序不能用来反推报文到达顺序。']
  ]},
  bytes: { title:'八字节的流，什么时候能读？', stages:[
    ['先到 EFGH','收到偏移 4 开始的四个字节和 FIN，最终大小已知为 8。开头仍有缺口，当前读不出内容。'],
    ['再到 AB','开头连续的两个字节已经可读。应用这一步先不调用 Read，等待观察下一段到来。'],
    ['CD 填补空洞','从 0 开始已连续到 8。接收顺序是 EFGH、AB、CD，读取顺序仍从 A 开始。'],
    ['应用一次读取三个字节','这次读取跨过了 AB 和 CD 的分界。读指针到 3，剩下 DEFGH 还在缓冲里。'],
    ['应用读完，再读得到 EOF','读指针等于最终大小。接收方现在能确认这个方向已经正常结束。']
  ]},
  recovery: { title:'缺失的是包号 3，等待的是偏移 200', stages:[
    ['先读到 200 字节','包 1 和 2 送来前两个区间。每段 100 字节，格子上方是这段的起始偏移。'],
    ['包 4、5 越过缺口','它们已经可以被确认，但这条流尚不能交付偏移 300 及之后的内容。'],
    ['收到对包 6 的确认','这里假设包 6 仅携带 PING。6 − 3 = 3，按包阈值判丢。偏移 200 的数据排队补发。'],
    ['包 7 送达同一段字节','包号更新为 7，偏移仍是 200。现在前 500 字节连起来了，全部可以交付。'],
    ['旧包 3 迟到','它也指向偏移 200，覆盖的内容此前已到。应用最终得到 500 字节。']
  ]},
  layers: { title:'从两条流到一份 UDP 载荷', stages:[
    ['选择两段内容','从流 0 的偏移 200 和流 4 的偏移 0 各取一段。图中显示解密后的逻辑结构，宽度不按字节数缩放。'],
    ['把操作编码成帧','两个 STREAM 帧各自记录流号和偏移。再捎带一个 ACK 帧，确认反方向上此前收到的包。'],
    ['共用包号 42','这些帧进入同一个 1-RTT 包。接收方确认包 42 时，发送端能查到这次发出的两段内容。'],
    ['送入 UDP','本例的 UDP 载荷只有这一个包。若数据报丢失，流 0 和流 4 各自都少了一段。']
  ]},
  stack: { title:'同一对请求，谁负责有序交付？', stages:[
    ['HTTP 语义保持一致','两边都要获取图片和样式表，状态码和方法的含义相同。'],
    ['HTTP 层安排请求','HTTP/2 帧在一条有序字节流上传送。HTTP/3 让每个普通请求使用独立的 QUIC 双向流。'],
    ['传输层确定交付范围','左边的 TCP 缺口可能阻塞两个响应。右边的 QUIC 只在各流内部保证字节有序。'],
    ['回到网络','TCP 路径由 TLS 记录保护 HTTP 内容。QUIC 使用 TLS 握手产生的密钥保护包，再通过 UDP 发送。']
  ]},
  versions: { title:'同为 Initial，首字节为什么不同？', stages:[
    ['定位版本字段','两行都先跳过偏移 0。长头的下四个字节给出版本，不能仅看开头一个字节猜版本。'],
    ['同一组类型位，按版本解释','此处是解除头部保护后的首字节。取第 5、4 位，v1 的 00 与 v2 的 01 都表示 Initial。'],
    ['沿长度找到 DCID','两个样本的 08 都表示目标连接 ID 占八字节。ID 相同不代表部署时两版可共用同一组保护密钥。']
  ]},
  datagram: { title:'移动解析游标，寻找下一帧', stages:[
    ['读类型字段', explicit.value?'31 的最低位为 1，下一项是长度。':'30 的最低位为 0，没有独立长度字段。'],
    ['确定载荷起点', explicit.value?'02 表示后面两个字节是本帧的数据。游标移到偏移 2。':'偏移 1 就是载荷起点。此时 02 也是消息的一部分。'],
    ['取走 DATAGRAM 消息',explicit.value?'取出 61 62，即 ab。只消费两个字节，游标移到偏移 4。':'取出 02 61 62 01，一直延伸到这个 QUIC 包的末尾。'],
    ['还有 PING 吗？', explicit.value?'有。01 仍在消息之外，下一次读取帧类型会得到 PING。':'没有。01 已经被消费，解析器到达包尾。']
  ]}
}))
const figure = computed(()=>diagrams.value[props.kind])
const steps = computed(()=>figure.value.stages.map(([title,text])=>({title,text})))
const byteState = (i:number, s:number)=>i<[0,0,0,3,8][s]?'read':s>=2 || i<2&&s===1?'ready':i>=4?'wait':'absent'
function frameState(i:number,s:number) {
  if (i===0) return s===0
  if (!explicit.value) return s===1?i===1:s>=2
  return [false,1,2,2,3][i]===s
}
</script>

<template>
  <FigurePlayer :title="figure.title" :steps="steps" v-slot="{step,select}">
    <div v-if="kind==='time'" class="time">
      <div class="switch">单次往返
        <button v-for="ms in [20,80]" :key="ms" :aria-pressed="ms===rtt" @click="rtt=ms;select(step)">{{ms}} ms</button>
      </div>
      <div class="plot">
        <div class="ticks"><span v-for="i in 4" :key="i">{{(i-1)*rtt}} ms</span></div>
        <div class="marker" :style="{left:step*100/3+'%'}"></div>
        <div v-for="(row,j) in [['TCP','TLS 1.3','请求往返'],['QUIC + TLS','请求往返']]" :key="j">
          <div class="protocol">{{j?'HTTP/3':'HTTP/2'}} <strong>{{step>=row.length?'首字节到达':step===row.length-1?'发出请求':'建立连接'}}</strong></div>
          <div class="bars">
            <i class="cursor" :style="{left:step*100/3+'%'}"></i>
            <div v-for="(label,i) in row" :key="i" :class="{past:i<step,live:i===step}">{{label}}</div>
          </div>
        </div>
      </div>
    </div>
    <div v-else-if="kind==='page'" class="page-scene">
      <div class="window"><div class="chrome"><span>● ● ●</span> GET /</div>
        <div class="document"><b>&lt;main&gt;</b> {{step===3?'ok0ok1ok2ok3':'…'}} <b>&lt;/main&gt;</b></div>
      </div>
      <div class="tree" :class="{active:step>0}"></div>
      <div class="cells">
        <div v-for="i in 4" :key="i" :class="{active:step>0}">
          <span>{{step>1?'GET':'src'}}</span><b>/{{i-1}}.js</b>
          <i class="download" :style="{width:step>=2?'100%':'0%',transitionDelay:(i%3)*.15+'s'}"></i>
        </div>
      </div>
    </div>
    <div v-else-if="kind==='bytes'" class="bytes">
      <div class="switch"><b>读偏移 {{[0,0,0,3,8][step]}}</b><span>FIN · 最终大小 8</span></div>
      <div class="cells eight">
        <div v-for="(v,i) in 'ABCDEFGH'" :key="i" :class="byteState(i,step)">
          <small>{{i}}</small><b>{{byteState(i,step)==='absent'?'·':v}}</b>
        </div>
      </div>
      <div class="ruler"><i :style="{left:([0,0,0,3,8][step]/8*100)+'%'}"></i></div>
      <div class="key"><span>缺口</span><span class="wait">缓存</span><span class="ready">可读</span><span class="read">已读</span></div>
      <div class="output">应用已读　<b>{{['∅','∅','∅','ABC','ABCDEFGH'][step]}}</b></div>
    </div>
    <div v-else-if="kind==='recovery'">
      <div class="switch">流 0 · 字节偏移 <b>可交付 {{step>=3?500:200}} B</b></div>
      <div class="cells">
        <div v-for="i in 5" :key="i" :class="i<3||step>=3?'ready':i===3?'gap':step>0?'wait':'absent'">
          <small>{{(i-1)*100}}</small><b>{{i===3&&step<3?'缺口':i>3&&step===0?'—':'PN '+(i===3?7:i)}}</b>
        </div>
      </div>
      <div class="ruler"><i :style="{left:step>=3?'100%':'40%'}"></i></div>
      <div class="output" :key="step">{{['已有 PN 1、2','收到 PN 4、5，仍缺 3','PN 6 到达 → ACK 上界为 6','PN 7 → [200, 300)','PN 3 → 重复区间，新增 0 B'][step]}}</div>
    </div>
    <div v-else-if="kind==='layers'" class="envelope" :class="{lit:step===3}">
      UDP 数据报
      <div class="envelope" :class="{lit:step===2}">1-RTT · PN 42
        <div class="cells"><div :class="{active:step===2}">短头</div><div :class="{active:step===1}">ACK</div></div>
        <div class="cells">
          <div v-for="(value,i) in ['偏移 200 · 100 B','偏移 0 · 60 B']" :key="i" :class="{ready:step<=1}">
            <b>STREAM {{i*4}}</b><small>{{value}}</small>
          </div>
        </div>
      </div>
    </div>
    <div v-else-if="kind==='stack'" class="stack">
      <div v-for="(pair,i) in [['HTTP/2','HTTP/3'],['流 1 和 3 · HPACK','流 0 和 4 · QPACK'],['TLS / TCP 有序字节流','QUIC 各流独立有序'],['TCP 段','UDP 数据报']]" :key="i" class="cells">
        <div v-for="(value,j) in pair" :key="j" :class="{active:step===i}">{{value}}
          <div v-if="i===2" class="mini"><i v-for="k in (j?2:1)" :key="k"></i></div>
        </div>
      </div>
    </div>
    <div v-else-if="kind==='versions'">
      <div class="cells legend"><span>首字节</span><span>版本</span><span>长度</span></div>
      <div v-for="(v,i) in ['00 00 00 01','6b 33 43 cf']" :key="i" class="cells fields">
        <div :class="{active:step===1}"><b>{{i?'d3':'c3'}}</b></div>
        <div :class="{active:step===0}"><b>{{v}}</b></div>
        <div :class="{active:step===2}"><b>08</b></div>
      </div>
      <div class="output" :key="step">{{['第一行 v1 · 第二行 v2','11[00]0011　11[01]0011','DCID　83 94 c8 f0 3e 51 57 08'][step]}}</div>
    </div>
    <div v-else>
      <div class="switch">类型
        <button v-for="v in [true,false]" :key="String(v)" :aria-pressed="explicit===v" @click="explicit=v;select(0)">{{v?'31 有长度':'30 无长度'}}</button>
      </div>
      <div class="cells">
        <div v-for="(v,i) in [explicit?'31':'30','02','61','62','01']" :key="i" :class="{active:frameState(i,step)}">
          <small>+{{i}}</small><b>{{v}}</b>
        </div>
      </div>
      <div class="bars frame">
        <div class="past">类型</div><div v-if="explicit">长度</div><div :style="{flex:explicit?2:4}">消息</div><div v-if="explicit">PING</div>
      </div>
    </div>
  </FigurePlayer>
</template>

<style scoped>
.switch,.ticks,.protocol,.key { display:flex; align-items:center; justify-content:space-between; gap:6px; font-size:13px; margin-bottom:12px }
.switch button { padding:4px 10px; min-height:32px; background:var(--vp-c-bg); border-radius:7px; border:1px solid var(--vp-c-divider); font-size:13px }
.switch button:first-of-type { margin-left:auto }
.switch [aria-pressed=true],.read { color:white; background:var(--vp-c-brand-3) }
.plot { position:relative; margin:20px 14px 0 }
.ticks { color:var(--vp-c-text-2); margin:0 -12px; font-size:12px }
.protocol { margin:16px 0 4px }
.protocol strong,.output b,.document b { color:var(--vp-c-brand-1) }
.marker { position:absolute; top:25px; height:6px; width:2px; background:var(--vp-c-brand-1); z-index:1; transition:left .5s ease }
.marker:before,.ruler i { width:8px; height:8px; position:absolute; content:''; border-radius:50%; background:var(--vp-c-brand-1); transform:translateX(-40%) }
.bars { position:relative; display:flex; font-size:12px; font-weight:600; text-align:center }
.cursor { position:absolute; width:2px; height:100%; background:var(--vp-c-brand-1); transition:left .5s ease }
.bars>div { width:33.3333%; background:var(--vp-c-bg); color:var(--vp-c-text-2); padding:10px 0; border:1px solid var(--vp-c-divider); border-radius:5px; transition:background .4s }
.bars .past { background:var(--vp-c-brand-soft); color:var(--vp-c-brand-1) }
.bars .live,.cells .active,.tree.active { color:var(--vp-c-brand-1); border-color:currentColor; background:var(--vp-c-brand-soft) }
.bars.frame>div { flex:1; border:0; padding:5px 0 }
.frame>div:last-child { background:var(--vp-c-tip-soft); color:var(--vp-c-tip-1) }
.window,.output,.cells>div,.envelope { background:var(--vp-c-bg); border:1px solid var(--vp-c-divider); border-radius:9px }
.chrome,.document,.output,.envelope { padding:10px 12px }
.chrome { font-size:12px; border-bottom:1px solid var(--vp-c-divider) }
.chrome span { margin-right:14px; letter-spacing:1px; color:var(--vp-c-brand-1) }
.document,.output,.cells b { font:600 14px/1.65 var(--vp-font-family-mono) }
.document,.output { text-align:center; animation:reveal .35s ease-out }
.output { margin-top:14px }
@keyframes reveal { from {opacity:.3; transform:translateY(3px)} }
.tree { margin:0 auto; width:75%; height:20px; border:1px solid var(--vp-c-divider); color:var(--vp-c-text-3); border-width:0 2px; position:relative }
.tree:before,.tree:after { content:''; position:absolute; top:0; height:100%; width:2px; background:currentColor; left:33.33% }
.tree:after { left:66.66% }
.cells { display:flex; gap:6px; text-align:center; margin:6px 0 }
.cells>div,.cells>span { flex:1; min-width:0; padding:9px 0; font-size:13px; transition:background .35s, color .35s, border-color .35s }
.cells>div { position:relative; overflow:hidden }
.cells b, .cells small { display:block }
.cells small { font-size:12px }
.cells .gap { color:var(--vp-c-danger-1); border-style:dashed; border-color:currentColor }
.cells .wait,.key .wait { background:var(--vp-c-warning-soft); color:var(--vp-c-warning-1) }
.cells .ready,.key .ready { background:var(--vp-c-brand-soft); color:var(--vp-c-brand-1) }
.cells .read,.key .read { background:var(--vp-c-brand-3); color:white }
.ruler { height:2px; background:var(--vp-c-divider); position:relative; margin:12px 5px 18px }
.ruler i { top:-3px; transition:left .5s ease }
.key { justify-content:center; font-size:12px }
.key span { background:var(--vp-c-bg); border-radius:4px; padding:3px 8px }
.envelope { font-weight:600; font-size:13px; transition:box-shadow .3s }
.envelope .envelope { margin-top:7px; background:var(--vp-c-bg-soft) }
.envelope.lit { box-shadow:inset 0 0 0 2px var(--vp-c-brand-1) }
.stack .cells { margin:0; font-weight:550 }
.stack .cells + .cells div { margin-top:12px; overflow:visible }
.stack .cells + .cells div:before { content:''; width:1px; height:12px; position:absolute; left:50%; top:-13px; background:var(--vp-c-text-3) }
.mini { display:flex; gap:5px; padding:4px 10px 0 }
.mini i { flex:1; background:var(--vp-c-brand-1); height:5px; border-radius:4px }
.legend,.fields { display:grid; grid-template-columns:1fr 2.6fr 1fr; text-align:center }
.legend span { padding:0; color:var(--vp-c-text-2) }
.download { height:4px; background:currentColor; position:absolute; bottom:0; left:0; transition:width .8s ease }
@container (max-width:380px) {
  .cells { gap:3px }
  .cells>div,.cells b,.document,.envelope,.output { font-size:12px }
  .envelope { padding:8px }
  .bars { font-size:11px }
}
</style>
