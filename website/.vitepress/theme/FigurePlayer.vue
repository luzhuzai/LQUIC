<script setup lang="ts">
import { onMounted, onUnmounted, ref, watch } from 'vue'

const props = withDefaults(defineProps<{
  title: string
  steps: { title: string, text: string }[]
  initial?: number
}>(), { initial: 0 })
const step = ref(props.initial)
const playing = ref(false)
let preview = props.initial > 0
let timer: ReturnType<typeof setTimeout> | undefined

function pause() {
  clearTimeout(timer)
  playing.value = false
}
function select(i: number) {
  pause()
  preview = false
  step.value = Math.min(props.steps.length - 1, Math.max(0, i))
}
function advance() {
  step.value++
  if (step.value === props.steps.length - 1) pause()
  else schedule()
}
function schedule() {
  // Give longer explanations more time. Never start playback automatically.
  timer = setTimeout(advance, Math.max(2900, props.steps[step.value].text.length * 98))
}
function toggle() {
  if (playing.value) return pause()
  if (step.value >= props.steps.length - 1 || preview) step.value = 0
  preview = false
  playing.value = true
  schedule()
}
function onVisibility() {
  if (document.hidden) pause()
}
watch(() => props.title, () => {
  select(props.initial)
  preview = props.initial > 0
})
onMounted(() => document.addEventListener('visibilitychange', onVisibility))
onUnmounted(() => {
  pause()
  document.removeEventListener('visibilitychange', onVisibility)
})
</script>

<template>
  <figure class="lesson-player" :aria-label="title">
    <div class="fp-head">
      <strong>{{title}}</strong>
      <span>{{step+1}} / {{steps.length}}</span>
    </div>
    <div class="fp-stage">
      <slot :step="step" :playing="playing" :select="select" />
    </div>
    <div class="fp-progress">
      <button v-for="(item,i) in steps" :key="i" :class="{past:i<step}"
        :aria-current="i===step?'step':undefined"
        :title="item.title" :aria-label="'第 '+(i+1)+' 步，'+item.title" @click="select(i)"></button>
    </div>
    <figcaption class="fp-caption" aria-live="polite" aria-atomic="true">
      <strong>{{ steps[step].title }}</strong>
      <div>{{ steps[step].text }}</div>
    </figcaption>
    <div class="fp-row">
      <button class="fp-play" @click="toggle">
        <svg viewBox="0 0 16 16" aria-hidden="true">
          <path v-if="playing" d="M3 2h4v12H3zm6 0h4v12H9z"/>
          <path v-else d="M3 1l11 7-11 7z"/>
        </svg>{{ playing ? '暂停' : step===steps.length-1 ? '重播' : '播放' }}
      </button>
      <button @click="select(step-1)" :disabled="!step">上一步</button>
      <button @click="select(step+1)" :disabled="step===steps.length-1">下一步</button>
    </div>
  </figure>
</template>

<style scoped>
.lesson-player {
  margin:24px 0; padding:18px; border:1px solid var(--vp-c-divider); border-radius:16px;
  background:var(--vp-c-bg-soft); color:var(--vp-c-text-1); font-size:14px; line-height:1.6;
  font-variant-numeric:tabular-nums; container-type:inline-size;
}
.fp-head, .fp-row { display:flex; align-items:center; gap:8px; justify-content:space-between }
.fp-head { margin-bottom:16px; font-size:15px }
.fp-head strong { font-weight:650; overflow-wrap:anywhere }
.fp-head span { white-space:nowrap; font:600 13px var(--vp-font-family-mono); color:var(--vp-c-brand-1) }
.fp-stage { min-width:0; overflow-wrap:anywhere; isolation:isolate }
.fp-progress { display:flex; gap:5px; margin:6px 0 3px }
.fp-progress button { flex:1; padding:12px 0 }
.fp-progress button::before { content:''; display:block; height:4px; background:var(--vp-c-divider); border-radius:4px }
.fp-progress button.past::before { background:var(--vp-c-brand-1); opacity:.45 }
.fp-progress button:hover::before, .fp-progress [aria-current]::before { background:var(--vp-c-brand-1) }
.fp-caption { display:block; min-height:6.2em; color:var(--vp-c-text-2); line-height:1.72; margin-bottom:10px }
.fp-caption strong { display:block; font-size:15px; color:var(--vp-c-text-1); margin-bottom:3px }
.fp-row button { border:1px solid var(--vp-c-divider); background:var(--vp-c-bg); padding:6px 13px; border-radius:8px; font-weight:550; min-height:36px }
.fp-row .fp-play { background:var(--vp-c-brand-3); display:flex; align-items:center; gap:6px; color:white; margin-right:auto; border-color:transparent }
.fp-play svg { width:12px; height:12px; fill:currentColor }
.fp-row button:hover:enabled { border-color:var(--vp-c-brand-1) }
.fp-row button:disabled { opacity:.46; cursor:default }
.lesson-player button:focus-visible { outline:2px solid var(--vp-c-brand-1); outline-offset:2px }
@media(max-width:600px) { .lesson-player { padding:12px; margin-inline:-10px; border-radius:12px } }
@container (max-width:400px) {
  .fp-row button { padding:6px 10px; font-size:13px }
  .fp-caption { font-size:13px; min-height:7.8em }
  .fp-head { font-size:14px }
}
@media(prefers-reduced-motion:reduce) { .lesson-player :deep(*) { animation:none!important; transition:none!important } }
</style>
