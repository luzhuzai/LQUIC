<script setup>
import { ref, computed } from 'vue'
import { parseHeader, ackModel, lossModel, advanceWindow, credit } from './models.mjs'
import vectors from './vectors.json'
defineProps({mode:String})
const raw=ref(vectors.v1), dcid=ref(8)
const header=computed(()=>{
  try {return parseHeader(raw.value,dcid.value)}
  catch(e){return {error:e.message}}
})
const selected=ref([2,3,4,7,9,10])
const ack=computed(()=>ackModel(selected.value))
function flip(i){selected.value=selected.value.includes(i)?selected.value.filter(n=>n!==i):[...selected.value,i]}
const largest=ref(5),elapsed=ref(85),rtt=ref(80)
const loss=computed(()=>lossModel(largest.value,elapsed.value,rtt.value))
const initial={window:10,threshold:Infinity}
const rounds=ref([initial])
const last=computed(()=>rounds.value.at(-1))
function round(type){rounds.value.push(advanceWindow(last.value,type))}
const a=ref(80), b=ref(50), stream=ref(100), connection=ref(150)
const remaining=computed(()=>credit(a.value,b.value,stream.value,connection.value))
const order=ref([])
const frames=['A₀','A₁','A₂','B₀','B₁','B₂']
function readable(i){
  if(!order.value.includes(i)) return '未到'
  for(let n=i-i%3;n<i;n++) if(!order.value.includes(n)) return '缓存'
  return '可读'
}
</script>
<template>
  <section class="diagram lab">
    <template v-if="mode==='parser'">
      <div class="tools">
        <button @click="raw=vectors.v1">v1 样本</button>
        <button @click="raw=vectors.v2">v2 样本</button>
        <button @click="raw=vectors.v1.slice(0,44)">截断样本</button>
      </div>
      <label>UDP 载荷 · 十六进制
        <textarea v-model="raw" spellcheck="false" maxlength="200000" rows="4"></textarea>
      </label>
      <label>短头 DCID 长度（字节）
        <select v-model="dcid"><option v-for="n in 21" :key="n" :value="n-1">{{n-1}}</option></select>
      </label>
      <div aria-live="polite" class="caption">{{header.error || header.type+' · '+header.note}}</div>
      <div v-for="f in header.fields" :key="f.name" class="field">
        <small>{{f.offset}}</small><b>{{f.name}}</b><code>{{f.value}}</code>
      </div>
    </template>
    <template v-else-if="mode==='ack'">
      <div class="matrix">
        <button v-for="n in 16" :key="n" :aria-pressed="selected.includes(n-1)" @click="flip(n-1)">{{n-1}}</button>
      </div>
      <div class="caption" aria-live="polite">{{ack.ranges.map(r=>'['+r.lo+', '+r.hi+']').join('　')||'还没有收到包，不能生成 ACK'}}</div>
      <div v-if="ack.hex">ACK 帧　<code>{{ack.hex}}</code></div>
      <div class="tools"><button @click="selected=[]">清空</button><button @click="selected=[2,3,4,7,9,10]">还原示例</button></div>
    </template>
    <template v-else-if="mode==='loss'">
      <label>最大已确认 PN
        <select v-model="largest"><option v-for="v in [1,2,4,5,6]" :key="v" :value="v">{{v}}</option></select>
      </label>
      <label>PN 3 已发送 {{elapsed}} ms <input type="range" min="0" max="300" v-model.number="elapsed"></label>
      <label>两种 RTT 的较大值 {{rtt}} ms <input type="range" min="8" max="240" step="8" v-model.number="rtt"></label>
      <div class="meter"><i :style="{width:(elapsed/3)+'%'}"></i><b :style="{left:(loss.delay/3)+'%'}"></b></div>
      <small>蓝绿色表示已经过的时间，橙线表示 {{loss.delay}} ms 时间阈值。</small>
      <div class="caption" aria-live="polite">
        {{largest<3?'缺少更大包号已确认的证据':loss.lost?'判丢 PN 3，改用新包号补发仍需交付的流区间':'继续等待，尚未达到阈值'}}<br>
        包阈值 {{loss.byNumber?'达到':'未达到'}} · 时间判据 {{loss.byTime?'成立':'不成立'}}
      </div>
      <div v-if="loss.lost" class="ribbon"><span>PN 3 缺失</span><span>STREAM 重新入队</span><span>PN 7 补发</span></div>
    </template>
    <template v-else-if="mode==='cwnd'">
      <div class="tools">
        <button :disabled="rounds.length>=20 || last.window>=1280" @click="round('ack')">整轮确认</button>
        <button :disabled="rounds.length>=20" @click="round('loss')">拥塞事件</button>
        <button @click="rounds=[initial]">重置</button>
      </div>
      <svg viewBox="0 0 320 150" role="img" aria-label="拥塞窗口随轮次变化，纵轴自动缩放">
        <path d="M10 5V140H315" stroke="currentColor" fill="none"/>
        <g v-for="(r,i) in rounds" :key="i" :transform="'translate('+(15+i*15)+',140)'">
          <rect x="0" :y="-120*r.window/Math.max(...rounds.map(v=>v.window))" width="10" :height="120*r.window/Math.max(...rounds.map(v=>v.window))" rx="2" :fill="i && r.window<rounds[i-1].window?'#eb9052':'#169887'"><title>{{i}} · {{r.window}} M</title></rect>
        </g>
      </svg>
      <div class="caption" aria-live="polite">第 {{rounds.length-1}} 轮 · cwnd {{last.window}} M · {{last.window*1200}} 字节<br>阈值 {{isFinite(last.threshold)?last.threshold+' M':'未设'}} · 下轮{{last.window < last.threshold?'慢启动':'拥塞避免'}}</div>
      <small>纵轴自动缩放，最多记录 19 轮。窗口达到 1280 M 时停止增长演示。</small>
    </template>
    <template v-else-if="mode==='flow'">
      <label>流 A 的最高偏移 {{a}} <input type="range" min="0" max="100" v-model.number="a"></label>
      <label>流 B 的最高偏移 {{b}} <input type="range" min="0" max="50" v-model.number="b"></label>
      <label>流 A 上限 {{stream}} <input type="range" min="100" max="240" v-model.number="stream"></label>
      <label>连接上限 {{connection}} <input type="range" min="150" max="350" v-model.number="connection"></label>
      流 A 已用 {{a}} / {{stream}}<div class="meter"><i :style="{width:a*100/stream+'%'}"></i></div>
      连接已用 {{a+b}} / {{connection}}<div class="meter"><i :style="{width:(a+b)*100/connection+'%'}"></i></div>
      <div class="caption" aria-live="polite">流 A 可新增 {{remaining}} 字节，即 min({{stream-a}}, {{connection-a-b}})</div>
    </template>
    <template v-else-if="mode==='mux'">
      <div class="mux">
        <button v-for="(frame,i) in frames" :key="frame" :data-state="readable(i)" :disabled="order.includes(i)" @click="order.push(i)">{{frame}} · {{readable(i)}}</button>
      </div>
      <div class="caption" aria-live="polite">到达顺序　{{order.map(i=>frames[i]).join(' → ')||'点击任意片段开始'}}</div>
      <div class="tools"><button @click="order=[2,3,4,5]">A 有缺口</button><button @click="order=[]">重置</button></div>
    </template>
  </section>
</template>
