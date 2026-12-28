<script setup lang="ts">
import { computed } from 'vue'
import FigurePlayer from './FigurePlayer.vue'
import CoreStrip from './CoreStrip.vue'
import CoreRoute from './CoreRoute.vue'
import { lessons } from './CoreSteps'

const props = defineProps<{ kind: keyof typeof lessons }>()
const lesson = computed(() => lessons[props.kind])
const wire = ['01','0a','00','03','61','62','63','00','00']
const noLength = ['01','08','00','61','62','63','00','00']
const sample = ['7b','9a','ec','34','d1','b1','c9','8d']
const cryptoLengths = [0,900,900,2150]
const application = ['Initial','Handshake','应用数据']
const delays = [241,482,964]
const packetAcked = [5,5,6,2]
const packetAge = [85,90,40,100]
const closeTimes = [0,199,200,350,600]
const windows = [12000,6000,6000,7200]
const rtt = [80,106,106,84]
function hasPacket(n:number, step:number) {
  return ![5,6,8].includes(n) || step===2 || (n===8 && step===1)
}
function octetTone(i:number, step:number) {
  if (i===0) return 'blue'
  if (step===0) return ''
  if (i<(step===3?3:4)) return 'yellow'
  if (i<7 || step===3) return 'green'
  return step===2?'blue':''
}
</script>

<template>
  <FigurePlayer :key="kind" v-bind="lesson" v-slot="{ step: s }">
    <div class="core">
      <template v-if="kind==='packets'">
        <div class="meta">明文载荷 <strong>{{s===3?8:9}} 字节</strong></div>
        <div class="cells mono">
          <span v-for="(byte,i) in (s===3?noLength:wire)" :key="i" :class="octetTone(i,s)">{{byte}}</span>
        </div>
        <div class="key"><b class="blue">控制帧</b><b class="yellow">STREAM 头</b><b class="green">应用字节</b></div>
        <CoreStrip label="交给流 0" :value="s===0?'尚未解析':s===3?'5 字节':'3 字节'"
          :bars="[[s>0?'a b c':'',3,s?'main':'off'],[s===3?'00 00':'',2,s===3?'main':'gap']]" />
      </template>

      <template v-else-if="kind==='varint'">
        <div class="meta">第一个字节 <strong>0x44</strong></div>
        <div class="cells mono"><span v-for="(bit,i) in '01000100'" :key="i" :class="i<2?'yellow':s?'green':''">{{bit}}</span></div>
        <div class="meta">第二个字节 <strong>0x9e</strong></div>
        <div class="cells mono"><span v-for="(bit,i) in '10011110'" :key="i" :class="s===2?'blue':''">{{bit}}</span></div>
        <div class="equation" :key="s">{{['01 → 2¹ = 2 字节','000100 → 4','4 × 256 + 158 = 1182'][s]}}</div>
      </template>

      <template v-else-if="kind==='headers'">
        <CoreStrip label="完整 Initial" value="1200 字节"
          :bars="[['头部',3,'alt'],['PN',2,'warm'],['受保护载荷',6,s===2?'main':'off']]" />
        <div class="meta">放大偏移 18–25 <strong>{{s===2?'已解除头部保护':'线上字节'}}</strong></div>
        <div class="cells mono">
          <span v-for="(b,i) in sample" :key="i" :class="i<4?(s===2?'green':'yellow'):s>=1?'blue':''">
            {{i<4&&s===2?['00','00','00','02'][i]:b}}
          </span>
        </div>
        <div class="axis"><span>18 ↑ 包号</span><span>22 ↑ 样本起点</span></div>
        <div class="equation">{{['Length = 1200 − 18','样本 [22,38) · 16 字节','c0 ⊕ 03 = c3 → PN 2'][s]}}</div>
      </template>

      <template v-else-if="kind==='cid'">
        <CoreRoute left="客户端" right="服务端" :step="s" :rows="[
          ['DCID D0 · SCID C0'], ['DCID C0 · SCID S0',true],
          ['NEW_CONNECTION_ID S1',true], ['DCID S1 · RETIRE 0']
        ]" />
        <div class="key"><span>客户端下次使用</span><b class="green">{{['D0','S0','S0','S1'][s]}}</b>
          <b v-if="s===2" class="blue">备用 S1</b><del v-if="s===3">S0</del></div>
      </template>

      <template v-else-if="kind==='numbers'">
        <div class="meta">低字节 {{s===2?'ff':'02'}} <strong>预期 {{s===2?259:255}}</strong></div>
        <svg viewBox="0 0 320 112" aria-hidden="true">
          <path d="M12 78 H308" class="line"/>
          <g v-for="i in [0,128,256,384,512]" :key="i" :transform="'translate('+(15+i*290/512)+',0)'">
            <path d="M0 74v9" class="line" /><text y="102">{{i}}</text>
          </g>
          <rect :x="15+(s===2?131:127)*290/512" width="145" y="59" height="18" fill="var(--sky)" />
          <path d="M160 54V82" class="line dashed"/>
          <path v-if="s>0" :d="s===1?'M16 62 Q82 -11 161 62':'M304 62 Q236 -11 159 62'" class="trace" :key="s"/>
          <text v-if="s>0" :x="s===1?82:236" y="18" class="strong">{{s===1?'+256':'−256'}}</text>
          <circle :cx="s===2?304:16" cy="69" r="5" fill="var(--amber)"/>
          <circle v-if="s" :cx="s===2?159:161" cy="69" r="6" fill="var(--vp-c-brand-1)"/>
        </svg>
        <div class="key"><b class="yellow">初值 {{s===2?'511':'2'}}</b><b class="blue">半窗 ±128</b><b v-if="s" class="green">PN {{s===2?255:258}}</b></div>
      </template>

      <template v-else-if="kind==='tls'">
        <CoreRoute left="客户端" right="服务端" :step="s" :rows="[
          ['Handshake · Finished'],['服务端通知入队',true,true],['1-RTT HANDSHAKE_DONE',true]
        ]" />
        <div class="states">
          <span :class="s===2?'green':'blue'">{{s===2?'已确认':'本地完成'}}</span>
          <span :class="s>0?'green':'yellow'">{{s>0?'已确认':'等 Finished'}}</span>
        </div>
      </template>

      <template v-else-if="kind==='crypto'">
        <CoreStrip label="Handshake 重组缓冲" :value="'highest '+[100,1000,2250,2250][s]"
          :bars="[['900',900,s?'main':'gap'],['900',900,s===3?'main':'gap'],['350',350,s===2?'warm':s===3?'main':'gap']]" />
        <div class="axis crypto-ticks"><span>100</span><span>1000</span><span>1900</span><span>2250</span></div>
        <CoreStrip label="已连续交给 TLS" :value="'next '+(100+cryptoLengths[s])"
          :bars="[['',cryptoLengths[s]],['',2150-cryptoLengths[s],'off']]" :marker="cryptoLengths[s]*100/2150" />
        <div class="equation">本次交付 {{[0,900,0,1250][s]}} 字节</div>
      </template>

      <template v-else-if="kind==='levels'">
        <div class="axis"><span>包号空间</span><span>客户端包号 →</span></div>
        <div v-for="(name,i) in application" :key="name" class="space">
          <span>{{name}}</span>
          <div class="cells mono">
            <span v-for="n in 3" :key="n" :class="i<2?(n===1?'blue':''):(n===3?s===2?'green':'':s>0?'yellow':'')">{{n-1}}</span>
          </div>
        </div>
        <div class="key"><b class="blue">握手过程</b><b class="yellow">0-RTT</b><b class="green">1-RTT</b></div>
      </template>

      <template v-else-if="kind==='ack'">
        <div class="meta">接收包号 <strong>{{3-s}} 个区间</strong></div>
        <div class="cells mono"><span v-for="n in 9" :key="n" :class="hasPacket(n+1,s)?'green':'hole'">{{n+1}}</span></div>
        <div class="ranges">
          <span v-for="n in 9" :key="n" :class="{on:hasPacket(n+1,s)}"></span>
        </div>
        <div class="equation">{{['[9,10] [7,7] [2,4]','[7,10] [2,4]','[2,10]'][s]}}</div>
        <div class="meta">ACK 编码 <strong>{{9-2*s}} 字节</strong></div>
        <div class="mono compact">{{['02 0a 00 02 01 00 00 01 02','02 0a 00 01 03 01 02','02 0a 00 00 08'][s]}}</div>
      </template>

      <template v-else-if="kind==='rtt'">
        <CoreStrip label="原始样本" :value="rtt[s]+' ms'" :bars="[['',rtt[s],'alt'],['',110-rtt[s],'off']]" />
        <CoreStrip label="修正样本" :value="[80,96,96,84][s]+' ms'"
          :bars="[['',[80,96,96,84][s]],['',s===1||s===2?10:0,'warm'],['',110-rtt[s],'off']]"/>
        <CoreStrip label="平滑 RTT" :value="['80','待更新','82','80.5'][s]+(s===1?'':' ms')"
          :bars="[['',[80,80,82,80.5][s]],['',[30,30,28,29.5][s],'off']]" :marker="80/110*100"/>
        <div class="axis"><span>0</span><span>刻度线为最小值 80</span><span>110 ms</span></div>
      </template>

      <template v-else-if="kind==='loss'">
        <div class="meta">{{packetAcked[s]>3?'包号差 '+(packetAcked[s]-3):'缺少后续确认'}} <strong>上界 {{packetAcked[s]}}</strong></div>
        <div class="cells mono"><span v-for="n in 6" :key="n" :class="n===3?'yellow':n===packetAcked[s]?'green':''">{{n}}</span></div>
        <CoreStrip label="PN 3 包龄" :value="packetAge[s]+' ms'"
          :bars="[['',packetAge[s],s===1?'main':'alt'],['',100-packetAge[s],'off']]" :marker="90"/>
        <div class="axis"><span>0</span><span>90 ms 阈值 ↑</span></div>
        <div class="equation">{{['等待 5 ms','时间判丢','包号判丢','不检查 PN 3'][s]}}</div>
      </template>

      <template v-else-if="kind==='pto'">
        <div class="meta">等待间隔 <strong>{{delays[s]}} ms</strong></div>
        <svg viewBox="0 0 320 138" aria-hidden="true">
          <path d="M14 98 H300" class="line"/>
          <g v-for="(d,i) in delays" :key="i">
            <path :d="'M'+[14,54,134][i]+' 98 q'+(d/241*20)+' '+[-62,-98,-144][i]+' '+(d/241*40)+' 0'"
              :class="[i<=s?'trace':'line dashed']" :style="{opacity:i===s?1:.35}"/>
            <text :x="[34,94,214][i]" :y="[58,40,17][i]" :class="{strong:s===i}">+{{d}}</text>
          </g>
          <g v-for="(t,i) in [0,241,723,1687]" :key="t">
            <circle :cx="[14,54,134,294][i]" cy="98" r="5" :fill="s>=i?'var(--vp-c-brand-1)':'var(--vp-c-divider)'"/>
            <text :x="[14,54,134,294][i]" y="125">{{t}}</text>
          </g>
        </svg>
        <div class="meta">距首次发送 <strong>下次到期 {{[241,723,1687][s]}} ms</strong></div>
      </template>

      <template v-else-if="kind==='streams'">
        <div class="axis"><span>字节偏移</span><span>每格 1 字节</span></div>
        <div v-for="id in [0,8]" :key="id">
          <div class="meta">流 {{id}} <strong>可读 {{id===0?(s===2?8:0):(s?3:0)}} 字节</strong></div>
          <div class="cells mono">
            <span v-for="i in 8" :key="i" :class="id===0?(s===2?'green':i>4?'yellow':'hole'):(s&&i<=3?'green':'')">{{i-1}}</span>
          </div>
        </div>
        <div class="key"><b class="green">连续可读</b><b class="yellow">缓存等待</b><b class="hole">缺口</b></div>
      </template>

      <template v-else-if="kind==='flow'">
        <CoreStrip label="流 A" :value="(s===3?95:80)+' / 100'"
          :bars="[[s?'60':'缺口 60',60,s?'main':'gap'],['20',20,'alt'],[s===3?'15':'',s===3?15:0,'warm'],['',s===3?5:20,'off']]" />
        <CoreStrip label="流 B" :value="(s>=2?50:0)+' / 100'"
          :bars="[[s>=2?'50':'',s>=2?50:0,'alt'],['',s>=2?50:100,'off']]"/>
        <CoreStrip label="连接累计" :value="[80,80,130,145][s]+' / 150'"
          :bars="[['A '+(s===3?95:80),s===3?95:80],[s>=2?'B 50':'',s>=2?50:0,'alt'],['', [70,70,20,5][s],'off']]"/>
        <div class="equation">连接剩余 {{[70,70,20,5][s]}} 字节</div>
      </template>

      <template v-else-if="kind==='backpressure'">
        <CoreStrip label="接收端" :value="'消费至 '+[0,31,32,32][s]"
          :bars="[['已读',[0,31,32,32][s]], [s?'未读':'缺口',s===0?63:s===1?33:32,s?'alt':'gap'],['',s===0?1:0,'warm'],['',32,'off']]"
          :marker="s<2?200/3:100" />
        <div class="return" :class="{delivered:s===3}">
          <span>MAX_DATA</span><b>{{s<2?'—':s===2?'96 ↓':'96 ✓'}}</b>
          <span>MAX_STREAM_DATA</span><b>{{s<2?'—':s===2?'96 ↓':'96 ✓'}}</b>
        </div>
        <CoreStrip label="发送端已知上限" :value="s<3?'64':'96'"
          :bars="[['已发 64',64,'alt'],[s===3?'可写 32':'等待',32,s===3?'main':'gap']]" :marker="s===3?100:200/3" />
      </template>

      <template v-else-if="kind==='congestion'">
        <div class="meta">拥塞窗口 <strong>{{windows[s]}} 字节</strong></div>
        <svg viewBox="0 0 320 128" aria-hidden="true">
          <path d="M51 11 V104 H309 M51 60 H309" class="line dashed"/>
          <text x="24" y="22">12k</text><text x="24" y="65">6k</text>
          <g v-for="(w,i) in windows" :key="i" :opacity="s>=i?1:0.2">
            <rect :x="65+i*65" :y="104-w*88/12000" width="36" :height="w*88/12000" rx="4"
              :fill="i===s?'var(--vp-c-brand-1)':'var(--blue)'"/>
            <text :x="83+i*65" y="122">{{['起点','判丢','4 ACK','5 ACK'][i]}}</text>
          </g>
        </svg>
        <CoreStrip label="累计确认计数" :value="['未开始','0 / 6000','4800 / 6000','6000 → 0'][s]"
          :bars="[['',s===2?4:0,'warm'],['',s===2?1:5,'off']]" />
      </template>

      <template v-else-if="kind==='migration'">
        <CoreRoute left="客户端" right="服务端" :step="s" :rows="[
          ['300 B · 新来源'],['挑战 X · 小包',true],['响应 X'],['挑战 Y · 1200 B',true],['响应 Y']
        ]" />
        <div class="states">
          <span :class="s>=2?'green':'yellow'">地址 {{s>=2?'✓':'待验证'}}</span>
          <span :class="s===4?'green':'yellow'">1200 B {{s===4?'✓':'待验证'}}</span>
        </div>
      </template>

      <template v-else-if="kind==='close'">
        <div class="meta">本地时钟 <strong>{{closeTimes[s]}} ms</strong></div>
        <CoreStrip label="连接状态" :value="s===4?'closed':s>=3?'draining':'closing'"
          :bars="[['closing',s<3?600:350,'warm'],['draining',s<3?0:250,'alt']]"
          :marker="closeTimes[s]/6" />
        <div class="axis"><span>0</span><span>200</span><span>400</span><span>600 ms</span></div>
        <CoreStrip label="保留时间" :value="'还剩 '+(600-closeTimes[s])+' ms'"
          :bars="[['',closeTimes[s],'off'],['',600-closeTimes[s]]]" />
      </template>
    </div>
  </FigurePlayer>
</template>

<style scoped>
.core {
  --blue:#265794; --sky:#dceaff; --amber:#884709; --sun:#fce4bb;
  display:grid; gap:12px; padding:14px; background:var(--vp-c-bg);
  border:1px solid var(--vp-c-divider); border-radius:12px; font-size:13px;
  grid-template-columns:minmax(0,1fr);
}
.dark .core { --blue:#aed0ff; --sky:#223d61; --amber:#ffcc80; --sun:#513b1c }
.meta,.axis,.states,.key,.return { display:flex; justify-content:space-between; align-items:center; gap:4px; flex-wrap:wrap }
.meta strong,.return b { color:var(--vp-c-brand-1) }
.axis { color:var(--vp-c-text-2); font:12px/1.6 var(--vp-font-family-mono) }
.cells,.ranges { display:flex; gap:3px }
.cells span,.ranges span { flex:1 1 0; min-width:0 }
.cells span,.states span,.key b {
  background:var(--vp-c-bg-soft); border:1px solid transparent; border-radius:6px; text-align:center;
  font-weight:600; line-height:32px; transition:background-color .3s,color .3s;
}
.key { justify-content:center; gap:6px }
.key b,.states span { padding:0 9px; line-height:26px; font-size:12px; font-weight:550 }
.states span { flex:auto }
.core .yellow { background:var(--sun); color:var(--amber) }
.core .blue { background:var(--sky); color:var(--blue) }
.core .green { background:var(--vp-c-brand-3); color:#fff }
.core .hole { border:1px dashed var(--vp-c-text-3); color:var(--vp-c-text-2); background:transparent }
.mono,.equation { font-family:var(--vp-font-family-mono); font-size:clamp(12px,4.6cqi,15px) }
.equation,.compact { text-align:center; padding:8px 0; color:var(--vp-c-brand-1); background:var(--vp-c-brand-soft); border-radius:6px }
.compact { font-size:clamp(11px,4cqi,14px) }
.equation { font-weight:650 }
.space { display:grid; grid-template-columns:minmax(82px,1fr) 2fr; align-items:center }
.return { display:grid; grid-template-columns:1fr auto; color:var(--vp-c-text-2); font:12px/1.6 var(--vp-font-family-mono); border-left:2px dashed var(--vp-c-divider); padding:2px 10px; margin-left:6px }
.return.delivered { border-color:var(--vp-c-brand-1) }
.ranges { gap:0; margin-top:-10px }
.ranges span { height:8px; border-radius:0 }
.ranges .on { border-bottom:3px solid var(--vp-c-brand-1) }
.crypto-ticks { display:grid; gap:0; grid-template-columns:42fr 42fr 16fr; position:relative; margin-top:-10px; font-size:11px }
.crypto-ticks span:last-child { position:absolute; right:0 }
.crypto-ticks span:nth-child(2),.crypto-ticks span:nth-child(3){ transform:translateX(-15px) }
svg { display:block; width:100%; max-width:450px; margin:auto; overflow:visible }
svg text { fill:var(--vp-c-text-2); text-anchor:middle; font-size:14px; font-family:var(--vp-font-family-mono) }
svg .strong { fill:var(--vp-c-brand-1); font-weight:700 }
svg g,svg circle { transition:opacity .4s,fill .3s }
.line,.trace { fill:none; stroke:var(--vp-c-text-3); stroke-width:1.25 }
.dashed { stroke-dasharray:4 4 }
.trace { stroke:var(--vp-c-brand-1); stroke-width:2.5; stroke-dasharray:300; animation:draw .65s ease-out }
@keyframes draw { from {stroke-dashoffset:300} }
@container (max-width:355px) {
  .core {padding:10px; font-size:12px}
  .key b,.states span {padding:0 5px; font-size:11px}
  .cells {gap:2px}
}
@media (prefers-reduced-motion: reduce) {
  .core * { animation:none!important; transition:none!important }
}
</style>
