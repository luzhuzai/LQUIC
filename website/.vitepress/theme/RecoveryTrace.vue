<script setup lang="ts">
import {computed, ref} from 'vue'
import logs from './trace.json'
import { data as points } from './breakpoints.data'

const options = {threshold:'先收到 ACK 6', timer:'先到 90 ms', reorder:'原包及时到达'}
const labels: Record<string, string> = {
  sent:'发出六包', gap:'首次确认', threshold:'包号判丢', alarm:'定时判丢', repair:'收到新包', late:'补齐缺口', done:'最终确认'
}
const mode = ref<keyof typeof logs>('threshold')
const index = ref(1)
const steps = computed(() => logs[mode.value])
const row = computed(() => steps.value[index.value])
const point = computed(() => points[row.value.Step])
function choose(key: keyof typeof logs) {
  mode.value = key
  index.value = 2
}
const notes = computed(() => ({
  sent:'每写两字节便单独发包。发送端已登记这些包，接收端还没有见到它们。',
  gap:'接收端已读 AB、CD。GH、IJ 虽已确认，却要等偏移 4 上的 EF。发送端仍跟踪 PN 3 和 6。',
  threshold:'PN 6 带来 KL。ACK 上界从 5 升到 6，包号差达到 3。PN 3 退出在途集合，EF 回到待发队列，此时还没发 PN 7。',
  alarm:'没有新 ACK。定时器判丢 PN 3，并在返回前发出 PN 7。PN 6 和 7 仍在途，所以在途总量看似没变。',
  late:'此时原包 PN 3 到达，EF、GH、IJ 一起可读。下一份 ACK 还未发出，所以发送端仍跟踪两包。',
  repair:mode.value==='timer'?'PN 7 送达 EF，应用读到 J。KL 还在 PN 6 里，尚未到达。':'PN 7 送达 EF，应用可以读到 L。接收包号中还缺 3，字节序列却已完整。',
  done:mode.value==='reorder'?'PN 6 带来 KL。最终 ACK 覆盖六包，全程没有判丢。':
    (mode.value==='timer'?'PN 6 送达 KL。':'')+'原包 PN 3 晚到，没有第二份 EF。最后的 ACK 清空在途字节，历史判丢计数仍为 1。'
} as Record<string,string>))
function state(i:number) {
  if (i*2 <= row.value.Read.length) return '已读'
  if (row.value.Buffered && i >= 4 && i <= 3 + row.value.Buffered/2) return '缓存'
  return '未到'
}
</script>

<template>
  <section class="replay" aria-label="LQUIC Go 测试逐步回放">
    <div class="top"><strong>Go 测试回放</strong><span>t = {{ row.TimeMS }} ms</span></div>
    <div class="modes">
      <button v-for="(name,key) in options" :key="key" :aria-pressed="mode===key" @click="choose(key)">{{name}}</button>
    </div>
    <div class="steps">
      <button v-for="(item,i) in steps" :key="item.Step" :aria-current="i===index?'step':undefined" @click="index=i">
        <span>{{ i+1 }}</span>{{ labels[item.Step] }}
      </button>
    </div>
    <div class="strip">
      <div v-for="(pair,i) in ['AB','CD','EF','GH','IJ','KL']" :key="pair" :data-state="state(i+1)">
        <strong>{{ pair }}</strong>{{ state(i+1) }}
      </div>
    </div>
    <div class="ledger">
      <div>发送端在途<b>{{ row.Flight }} B</b></div><div>待发帧<b>{{ row.Pending }}</b></div>
      <div>累计判丢<b>{{ row.Lost }} 包</b></div><div>接收端缓存<b>{{ row.Buffered }} B</b></div>
    </div>
    <div class="line">接收区间 <code>{{ row.Ranges.join(' ') || '∅' }}</code></div>
    <div class="line">应用已读 <code>{{ row.Read || '∅' }}</code></div>
    <div class="note" aria-live="polite">
      <div>{{ notes[row.Step] }}</div>
      <div class="where">
        <strong>{{ point.name }}</strong>
        <a :href="point.href" target="_blank" rel="noopener">{{ point.file }} · L{{ point.line }} ↗</a>
      </div>
      <code class="statement">{{ point.code }}</code>
    </div>
    <div class="top">
      <button :disabled="index===0" @click="index--">← 上一步</button>
      <span>{{ index+1 }} / {{ steps.length }}</span>
      <button :disabled="index===steps.length-1" @click="index++">下一步 →</button>
    </div>
  </section>
</template>

<style scoped>
.replay { margin:24px 0; padding:20px; background:var(--vp-c-bg-soft); border:1px solid var(--vp-c-divider); border-radius:16px; font-size:14px; font-variant-numeric:tabular-nums }
.top,.modes,.steps,.strip,.ledger { display:flex; align-items:center; gap:6px; justify-content:space-between }
.top span { font-family:var(--vp-font-family-mono); color:var(--vp-c-brand-1) }
button { padding:6px 10px; border:1px solid var(--vp-c-divider); border-radius:7px; background:var(--vp-c-bg); font-weight:550 }
button:disabled { opacity:.45;cursor:default }
button[aria-pressed=true] { background:var(--vp-c-brand-3); color:white }
.modes,.steps,.strip,.ledger { margin:16px 0; text-align:center }
.modes button,.steps button,.strip div,.ledger div { flex:1 }
.steps button { border:0; font-size:13px; padding:0; background:none; color:var(--vp-c-text-2) }
.steps span { display:block; border-bottom:3px solid var(--vp-c-divider); margin-bottom:4px }
.steps [aria-current] span { border-color:currentColor }
.steps [aria-current] { color:var(--vp-c-brand-1) }
.strip div { padding:8px 0; border-radius:8px; background:var(--vp-c-bg); color:var(--vp-c-text-2); font-size:12px; transition:background-color .25s }
.strip strong,.ledger b { display:block; font-size:16px; font-family:var(--vp-font-family-mono) }
.strip [data-state="缓存"] { color:var(--vp-c-warning-1); background:var(--vp-c-warning-soft) }
.strip [data-state="已读"] { color:var(--vp-c-brand-1); background:var(--vp-c-brand-soft) }
.ledger div { color:var(--vp-c-text-2); font-size:13px }
.ledger b { color:var(--vp-c-text-1) }
.line { margin:6px 0 }
.note { background:var(--vp-c-bg); border-left:3px solid var(--vp-c-brand-1); margin:16px 0; padding:10px 14px; min-height:7em; line-height:1.75 }
.where { display:flex; flex-wrap:wrap; justify-content:space-between; margin:10px 0 4px; padding-top:8px; border-top:1px solid var(--vp-c-divider); font-size:12px }
.statement { display:block; white-space:pre-wrap; overflow-wrap:anywhere; line-height:1.7; padding:6px 9px }
@media(max-width:580px) {
  .replay { padding:12px; margin-inline:-10px }
  .modes button { padding:6px 2px; font-size:12px }
  .steps button,.ledger div { font-size:12px }
  .steps,.ledger { gap:2px }
  .note { min-height:9em }
}
</style>
