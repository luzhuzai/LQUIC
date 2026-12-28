<script setup lang="ts">
import { computed, ref } from 'vue'
import FigurePlayer from './FigurePlayer.vue'
import { secondSample } from './models.mjs'
import vectors from './vectors.json'

defineProps<{mode:'rtt'|'late'|'wire'}>()
const sample = ref(106)
const delay = ref(10)
const rtt = computed(()=>secondSample(sample.value,delay.value))
const late = [
  {title:'从同一组发包记录出发',text:'先发 PN 1 到 4。为单独比较包号阈值，假定所有待判包都未达到时间阈值。两行起始阈值均为 3。'},
  {title:'ACK 确认 PN 4',text:'4 − 1 = 3。两边都推断 PN 1 丢失，发送端用 PN 5 补发。此时 PN 2 仍然只差 2。'},
  {title:'迟到的确认覆盖 PN 1',text:'原包也到了。在下方的自适应示例中，计入这次乱序后阈值变成 4。上方的固定阈值仍为 3。'},
  {title:'ACK 确认 PN 5',text:'5 − 2 = 3。固定阈值路径会判丢 PN 2。开启自适应的示例继续等，避免了一次可能的误判。'},
  {title:'再发 PN 6 并收到确认',text:'6 − 2 = 4。自适应路径此时也会判丢 PN 2。若它真的丢失，放宽阈值可能让恢复更晚。'}
]
function status(pn:number,step:number,adaptive:number) {
  if (pn===6 && step<4 || pn===5 && step<1) return '未发'
  if (pn===4 && step>=1 || pn===1 && step>=2 || pn===5 && step>=3 || pn===6 && step===4) return '确认'
  if (pn===1 && step>=1 || pn===2 && step>=3+adaptive || pn===3 && step>=4 && !adaptive) return '判丢'
  return '在途'
}
const version = ref<'v1'|'v2'>('v1')
const wire = computed(()=>[
  {title:'以太网、IPv4 和 UDP',text:'这份离线样本的三个头部依次为 14、20、8 字节。跳过 42 字节，才到 QUIC 的相对偏移 0。'},
  {title:'首字节与版本',text:version.value==='v1'?'线上首字节 c0，后面四字节是版本 00 00 00 01。':'线上首字节 d7，后面四字节是版本 6b 33 43 cf。'},
  {title:'包号的位置',text:'Length 字段在相对偏移 16 和 17，之后是受保护的包号。包号起点对应捕获帧内的 42 + 18 = 60。'},
  {title:'保护样本的起点',text:'从包号起点再向后 4 字节，到捕获帧内偏移 64。接下来的 16 字节构成这个样本的取样区。'}
])
const octets = computed(()=>vectors[version.value].slice(0,76).match(/../g)!)
</script>

<template>
  <section v-if="mode==='rtt'" class="diagram lab">
    <label>第二个 RTT 样本　{{sample}} ms<input type="range" v-model.number="sample" min="60" max="160"></label>
    <label>对端报告 ACK 延迟　{{delay}} ms<input type="range" v-model.number="delay" min="0" max="50"></label>
    <div v-for="[label,value] in [['原始',sample],['最小',rtt.min],['修正',rtt.adjusted],['平滑',rtt.smoothed]]" :key="label" class="rt-row">
      <span>{{label}}</span><div class="meter"><i :style="{width:(Number(value)/1.6)+'%'}"></i><b style="left:50%"></b></div><b>{{value}} ms</b>
    </div>
    <small>橙线为首个样本 80 ms。所有横条使用同一量程 0–160 ms。</small>
    <div class="caption" aria-live="polite">
      {{rtt.applied ? '实际扣除 '+rtt.applied+' ms' : delay===0?'没有需要扣除的延迟':'扣除后会低于最小 RTT，保留原始样本'}}。
      平滑 RTT {{rtt.smoothed}} ms，RTT 偏差 {{rtt.variation}} ms。
    </div>
    <div class="tools"><button @click="sample=106;delay=10">还原示例</button><button @click="sample=84;delay=10">触碰下限</button><button @click="sample=120;delay=45">触碰上限</button></div>
  </section>
  <FigurePlayer v-else-if="mode==='late'" title="同一串 ACK，两种乱序容忍度" :steps="late" v-slot="{step}">
    <div class="events">
      <span v-for="(v,i) in ['发送','ACK 4','ACK 1','ACK 5','ACK 6']" :key="v" :class="{chosen:i===step}">{{v}}</span>
    </div>
    <div v-for="adaptive in [0,1]" :key="adaptive">
      <div class="head">{{adaptive?'QUICHE 自适应示例':'LQUIC 教学快照'}}<b>阈值 {{adaptive && step>=2 ? 4 : 3}}</b></div>
      <div class="cards">
        <div v-for="n in 6" :key="n" :data-state="status(n,step,adaptive)">
          <strong>{{n}}</strong>{{status(n,step,adaptive)}}
        </div>
      </div>
    </div>
  </FigurePlayer>
  <FigurePlayer v-else title="抓包帧内偏移与 QUIC 相对偏移" :steps="wire" v-slot="{step, select}">
    <div class="head">离线样本
      <button v-for="v in (['v1','v2'] as const)" :key="v" :aria-pressed="v===version" @click="version=v;select(step)">{{v}}</button>
    </div>
    <div class="events"><span v-for="(v,i) in ['以太网','IPv4','UDP','QUIC']" :key="v" :class="{chosen:step===0?i<3:i===3}">{{v}}</span></div>
    <div class="head">QUIC 的前 38 字节 <b>帧内 {{[42,42,60,64][step]}}</b></div>
    <div class="hex">
      <span v-for="(byte,i) in octets" :key="i" :class="{chosen:step===0?i===0:step===1?i<5:step===2?i===18:i>=22}"><small>{{i}}</small>{{byte}}</span>
    </div>
    <small>上方是十进制相对偏移，下方是十六进制线上字节。</small>
  </FigurePlayer>
</template>
<style scoped>
.rt-row { display:grid; grid-template-columns:36px 1fr 82px; gap:10px; align-items:center; margin-bottom:12px; font-size:13px }
.rt-row b { text-align:right }
.rt-row .meter { margin:0 }
.events,.cards,.hex,.head { display:flex; gap:6px; justify-content:space-between; text-align:center; font-size:13px; align-items:center }
.head { margin:14px 0 8px }
.head b { color:var(--vp-c-brand-1) }
.head button { background:var(--vp-c-bg); font-weight:600; border-radius:6px; padding:5px 13px }
.head button:first-child { margin-left:auto }
.events span,.cards div,.hex span { flex:1; background:var(--vp-c-bg); padding:7px 0; border-radius:6px; color:var(--vp-c-text-2); transition:background .4s }
.cards strong { display:block; font-size:16px }
.cards [data-state="确认"] { color:var(--vp-c-brand-1); background:var(--vp-c-brand-soft) }
.cards [data-state="判丢"] { color:var(--vp-c-danger-1); background:var(--vp-c-danger-soft) }
.cards [data-state="未发"] { opacity:.58 }
.events .chosen,.hex .chosen,.head button[aria-pressed=true] { color:#fff; background:var(--vp-c-brand-3) }
.hex { display:grid; grid-template-columns:repeat(10,1fr); font:600 14px var(--vp-font-family-mono); margin-bottom:10px; gap:4px }
.hex small { display:block; font:11px var(--vp-font-family-base); margin-bottom:4px }
@container(max-width:380px) {
  .hex { grid-template-columns:repeat(8,1fr) }
  .events,.cards { gap:3px; font-size:12px }
}
</style>
