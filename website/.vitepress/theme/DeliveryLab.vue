<script setup lang="ts">
import { computed, ref } from 'vue'
import FigurePlayer from './FigurePlayer.vue'

const lost = ref(1)
const names = ['A₁','A₂','B₁','B₂']
const lanes = [
  { name:'TCP', hint:'共用一条字节流', blocks:[0,1,2,3] },
  { name:'流 0', hint:'图片', blocks:[0,1] },
  { name:'流 4', hint:'样式表', blocks:[2,3] }
]
function state(index:number, lane:number, step:number) {
  if (index > step) return '未到'
  if (step===4) return '可读'
  if (index===lost.value) return '缺失'
  if (index>lost.value && lanes[lane].blocks.includes(lost.value)) return '等待'
  return '可读'
}
function readable(lane:number, step:number) {
  return lanes[lane].blocks.filter(i=>state(i,lane,step)==='可读').length * 100
}
function choose(which:number, select:(step:number)=>void) {
  lost.value=which
  select(3)
}
const stages = computed(()=>[
  ...names.map((name,i)=>{
    const missing = lost.value
    let text = i===missing
      ? name+' 没有到达。两边都要等缺失的字节，先看后续数据落在哪条流。'
      : i<missing
        ? '两边都能把 '+name+' 交给上层。每块占 100 字节。'
        : i>=2 && missing<2
          ? name+' 已到达。TCP 还缺图片的一段，QUIC 的样式表流却能独立推进。'
          : name+' 已经到达，但同一条流的前面有缺口，两边都要继续等。'
    if(i===3) text = [
      'TCP 从偏移 0 起就停住了。QUIC 的图片流也停在 0，样式表的 200 字节可以全部读出。',
      'TCP 只连续收到前 100 字节。QUIC 流 4 从自己的偏移 0 起连续收到 200 字节，样式表已经可读。',
      'B₂ 缺少本流前面的 B₁，TCP 与 QUIC 都要等。A 的 200 字节在两边都已可读。',
      '最后一块 B₂ 缺失，后面没有其他块。此时只能观察到样式表不完整。'
    ][missing]
    return {title:i===3?'缺口留在 '+names[missing]:name+(i===missing?' 在途中丢失':' 到达接收端'), text}
  }),
  {title:'补回 '+names[lost.value]+'，缺口消失',text:'现在 TCP 的连续前缀长 400 字节，两条 QUIC 流各有 200 字节可读。先前已经收到的块无需为此再传一次。'}
])
</script>
<template>
  <FigurePlayer title="图片丢一块，样式表还能读吗？" :steps="stages" :initial="3" v-slot="{step,select}">
    <div class="hol-choose">
      <span>丢失位置</span>
      <button v-for="(b,i) in names" :key="i" :aria-pressed="lost===i" @click="choose(i,select)">{{b}}</button>
    </div>
    <div class="journey">
      <svg viewBox="0 0 32 32" aria-label="服务端"><rect x="3" y="4" width="26" height="10" rx="2"/><rect x="3" y="18" width="26" height="10" rx="2"/><path d="M8 9h3M8 23h3M21 9h3M21 23h3"/></svg>
      <div class="track" :class="{missing:step===lost}">
        <b :key="step+'-'+lost" :class="{travel:true}">{{names[step===4?lost:step]}}</b>
      </div>
      <svg viewBox="0 0 32 32" aria-label="浏览器"><rect x="2" y="4" width="28" height="24" rx="3"/><path d="M2 11h28M6 8h1m3 0h1M7 23l6-7 4 5 3-3 5 5"/></svg>
    </div>
    <div v-for="(lane,k) in lanes" :key="k" class="hol-lane" :class="{tcp:k===0}">
      <div class="hol-label"><strong>{{k===0?'HTTP/2 · TCP':'HTTP/3 · '+lane.name}}</strong>{{lane.hint}}<b>可读 {{readable(k,step)}} B</b></div>
      <div class="hol-cells">
        <div v-for="(i,n) in lane.blocks" :key="i" :data-state="state(i,k,step)">
          <span>{{names[i]}}</span> {{state(i,k,step)}}
          <small>{{n*100}}–{{n*100+99}}</small>
        </div>
      </div>
      <div class="hol-strip"><i :style="{width:readable(k,step)/lane.blocks.length+'%'}"></i></div>
    </div>
    <div class="hol-end"><small>格内为字节编号，含首尾</small>
      <button @click="select(step===4?3:4)">{{step===4?'恢复缺口':'补齐缺口'}}</button>
    </div>
  </FigurePlayer>
</template>
<style scoped>
.hol-choose,.hol-label,.hol-cells,.journey,.hol-end { display:flex; align-items:center; gap:7px }
.hol-choose span { margin-right:auto; color:var(--vp-c-text-2) }
.hol-choose button,.hol-end button { padding:4px 12px; min-height:32px; font-weight:600; background:var(--vp-c-bg); border:1px solid var(--vp-c-divider); border-radius:7px }
.hol-choose [aria-pressed=true] { border-color:var(--vp-c-danger-1); background:var(--vp-c-danger-soft); color:var(--vp-c-danger-1) }
.journey { margin:10px 0; color:var(--vp-c-text-2) }
.journey svg { width:31px; stroke:currentColor; stroke-width:1.6; fill:none }
.track { flex:1; height:0; position:relative; border-top:1px dashed var(--vp-c-text-3) }
.travel { position:absolute; top:-13px; left:calc(100% - 36px); color:#fff; width:36px; text-align:center; height:25px; border-radius:5px; background:var(--vp-c-brand-3); animation:fly .85s ease-out }
.missing .travel { left:44%; background:var(--vp-c-danger-1) }
.missing .travel::after { content:' ×' }
@keyframes fly { from { left:0; opacity:.15 } }
.hol-lane { margin-top:10px }
.hol-label { font-size:13px; margin-bottom:5px; color:var(--vp-c-text-2) }
.hol-label strong { color:var(--vp-c-text-1) }
.hol-label b { margin-left:auto; color:var(--vp-c-brand-1) }
.tcp { padding-bottom:14px; border-bottom:1px solid var(--vp-c-divider) }
.hol-cells div { flex:1; text-align:center; padding:6px 0; border-radius:6px; font-size:13px; background:var(--vp-c-bg); color:var(--vp-c-text-2); transition:background .3s }
.hol-cells span { font-weight:700 }
.hol-cells small { display:block; font-size:11px; font-family:var(--vp-font-family-mono) }
.hol-cells [data-state=可读] { background:var(--vp-c-brand-soft); color:var(--vp-c-brand-1) }
.hol-cells [data-state=等待] { background:var(--vp-c-warning-soft); color:var(--vp-c-warning-1) }
.hol-cells [data-state=缺失] { background:var(--vp-c-danger-soft); color:var(--vp-c-danger-1); outline:1px dashed currentColor; outline-offset:-1px }
.hol-strip { height:3px; background:var(--vp-c-divider); margin-top:4px; border-radius:3px }
.hol-strip i { display:block; height:100%; background:var(--vp-c-brand-1); transition:width .55s ease; border-radius:3px }
.hol-end { justify-content:space-between; color:var(--vp-c-text-2); margin-top:10px }
.hol-end button { color:var(--vp-c-brand-1); font-size:13px }
@container (max-width:420px) {
  .hol-choose button { padding:4px 9px }
  .hol-cells,.hol-label { gap:4px }
  .hol-label,.hol-cells div { font-size:12px }
  .hol-cells small { font-size:10px }
}
</style>
