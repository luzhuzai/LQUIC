<script setup lang="ts">
import { computed } from 'vue'
import FigurePlayer from './FigurePlayer.vue'
import { scenes } from './EngineeringScenes'

const props = defineProps<{kind: string}>()
const scene = computed(() => scenes[props.kind])
</script>

<template>
  <FigurePlayer :key="kind" :title="scene.title" :steps="scene.steps" v-slot="{ step }">
    <div v-if="scene.peers" class="eng events">
      <div class="peers">
        <span v-for="peer in scene.peers" :key="peer">{{ peer }}</span>
      </div>
      <div v-for="(row,i) in scene.steps" :key="i" class="hop"
        :class="{back:row.back,active:i===step,complete:i<step}">
        <span class="event-label">{{ row.event }}</span>
        <div class="route" aria-hidden="true">
          <template v-if="kind==='architecture' && i%2===0">
            <svg class="clock" viewBox="0 0 22 22">
              <circle cx="11" cy="11" r="9" fill="var(--vp-c-bg)" stroke="currentColor" stroke-width="2"/>
              <path d="M11 5V11L15 14" stroke="currentColor" fill="none" stroke-width="2" />
            </svg>
          </template>
          <template v-else>
            <svg viewBox="0 0 300 12" preserveAspectRatio="none">
              <path d="M0 6H299L290 1V11L299 6" stroke="currentColor" stroke-width="1.4" fill="currentColor"/>
            </svg>
            <i v-if="i===step" class="dot"></i>
          </template>
        </div>
      </div>
    </div>
    <div v-else class="eng tracks" :class="'fig-'+kind">
      <div v-for="(lane,i) in scene.steps[step].lanes" :key="i" class="lane">
        <div class="legend">
          <span>{{ lane.label }}</span>
          <strong>{{ lane.value }}</strong>
        </div>
        <div class="strip" :class="{bar:lane.blocks.every(b=>!b.label), dense:lane.blocks.length>=8}">
          <span v-for="(block,j) in lane.blocks" :key="j"
            :class="['cell',block.tone]" :style="{ flexGrow:block.size }">{{ block.label }}</span>
          <i v-if="lane.cursor!=null" class="needle" aria-hidden="true" :style="{ left: (lane.cursor*100)+'%' }"></i>
        </div>
      </div>
    </div>
  </FigurePlayer>
</template>

<style scoped>
.eng {
  --ink: var(--vp-c-text-1);
  --c: var(--vp-c-brand-1);
  --blue: #165ca0;
  --red: #9a311e;
  --zone: var(--vp-c-bg);
  --mono: var(--vp-font-family-mono);
  --rail: var(--vp-c-divider);
  background: var(--zone);
  padding: clamp(10px,3cqi,18px);
  border: 1px solid var(--rail);
  border-radius: 11px;
  font-size: clamp(12px,3.6cqi,14px);
  color: var(--ink);
}
:global(.dark .eng) { --blue:#89bdff; --red:#ff9d84 }
.tracks { display:grid; row-gap:17px; padding-bottom:22px }
.legend { display:flex; flex-wrap:wrap; justify-content:space-between; gap:2px 6px; margin-bottom:8px; line-height:1.4 }
.legend strong { font-weight:600; color:var(--c) }
.strip { display:flex; align-items:stretch; gap:clamp(2px,0.65cqi,5px); position:relative }
.strip.bar { height:20px; gap:0; border-radius:5px; background:var(--vp-c-bg-soft) }
.cell {
  position:relative;
  min-width:0; flex:0 1 0;
  display:flex; align-items:center; justify-content:center;
  min-height:34px; line-height:1.2; text-align:center;
  color:var(--tone);
  background:color-mix(in srgb, var(--tone) 10%, var(--zone));
  border-radius:5px;
  transition:background .38s ease, color .38s ease, flex-grow .55s ease, box-shadow .3s ease;
  box-shadow:inset 0 -3px 0 color-mix(in srgb, var(--tone) 64%, transparent);
  padding-block:5px 7px;
  font-weight:600;
}
.dense .cell { font:600 clamp(11px,3.4cqi,14px)/1.1 var(--mono); white-space:nowrap }
.on { --tone:var(--c) }
.alt { --tone:var(--blue) }
.halt { --tone:var(--red); background:repeating-linear-gradient(-50deg, transparent 0 4px, color-mix(in srgb,var(--red) 11%,transparent) 4px 7px) }
.past,.empty { --tone:var(--vp-c-text-2); box-shadow:none; font-weight:500 }
.past { background:var(--vp-c-bg-soft) }
.empty { background:transparent; outline:1px dashed var(--vp-c-divider); outline-offset:-1px }
.bar .cell { border-radius:4px; min-height:0; padding:0; outline:none; box-shadow:none }
.bar .cell:not(.empty) { background:var(--tone) }
.needle {
  position:absolute; top:-4px; bottom:-4px; width:2px; margin-left:-1px;
  background:var(--ink); transition:left .55s ease; box-shadow:0 0 0 1.5px var(--zone)
}
.needle::after {
  content:''; position:absolute; left:-4px; bottom:-5px;
  border:5px solid transparent; border-bottom:7px solid var(--ink);
}
.fig-parse .dense .cell { font-size:clamp(10px,3.7cqi,15px); min-height:38px }
.fig-offloads .strip, .fig-handshake .strip, .fig-concurrency .strip { gap:0 }
.fig-offloads .cell, .fig-handshake .cell:not(.empty), .fig-concurrency .cell { border-radius:3px; outline:1px solid var(--zone); outline-offset:-1px }
.fig-offloads .empty { outline:1px dashed var(--rail) }
.fig-weak .cell { border-radius:50%; aspect-ratio:1; min-height:unset; padding:0; max-width:44px; box-shadow:none }
.fig-weak .strip { justify-content:space-between }
.fig-cpu .lane:nth-child(2) .cell { font-size:clamp(11px,3.3cqi,14px) }
.events { padding-bottom:14px; background-image:radial-gradient(var(--vp-c-divider) .65px,transparent .7px); background-size:13px 13px }
.peers { display:flex; justify-content:space-between }
.peers span { background:var(--vp-c-bg-soft); min-width:5em; text-align:center; border-radius:5px; padding-block:4px; color:var(--ink); font-weight:600 }
.hop {
  height:48px; margin-inline:2.5em; position:relative;
  display:flex; flex-flow:column; align-items:center; justify-content:center;
  color:var(--vp-c-text-2); transition:color .22s ease;
}
.hop::before,.hop::after { content:''; position:absolute; width:1px; height:100%; top:0; background:var(--rail) }
.hop::before { left:0 }
.hop::after { right:0 }
.event-label { background:var(--zone); line-height:1.3; text-align:center; padding:2px 5px; border-radius:5px }
.route { position:absolute; left:0; right:0; height:12px; bottom:1px; z-index:1 }
.route svg { display:block; width:100%; height:100%; opacity:.45 }
.route svg.clock { height:19px; width:19px; margin:-4px 0 0 -9px }
.back .route { transform:scaleX(-1) }
.active { color:var(--c); font-weight:650 }
.complete .route { color:var(--c) }
.active .route svg { opacity:1 }
.active .event-label { background:color-mix(in srgb, var(--c) 12%, var(--zone)) }
.active .clock { animation:tick .8s ease-out }
.dot { position:absolute; top:2px; left:calc(100% - 10px); width:8px; height:8px; background:currentColor; border-radius:50%; animation:travel .9s ease-out both }
@keyframes travel { from{left:0} }
@keyframes tick { from{ transform:rotate(-160deg) } }
@container (max-width:340px) {
  .peers span { min-width:4em }
  .hop { margin-inline:2em; height:52px }
  .route svg.clock { height:16px;width:16px;margin-left:-8px }
  .event-label { padding-inline:2px; font-size:11px }
  .tracks { row-gap:16px }
}
@media (prefers-reduced-motion: reduce) {
  .eng * { animation:none !important; transition:none !important }
}
</style>
