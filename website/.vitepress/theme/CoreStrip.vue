<script setup lang="ts">
// Each segment has a display label, a relative width and a visual role.
// Short segments can leave the label blank and put their value in the heading.
type Segment = [string, number, ('main' | 'alt' | 'warm' | 'gap' | 'off')?]
defineProps<{label: string; bars: Segment[]; value?: string; marker?: number}>()
</script>

<template>
  <div class="strip">
    <div class="legend"><span>{{label}}</span><strong>{{value}}</strong></div>
    <div class="band">
      <div v-for="([text, weight, tone], i) in bars" :key="i"
        :class="tone || 'main'" :style="{flexGrow:weight}">{{weight > 0 ? text : ''}}</div>
      <i v-if="marker !== undefined" :style="{left:marker+'%'}" />
    </div>
  </div>
</template>

<style scoped>
.strip { display:grid; gap:6px; min-width:0 }
.legend { display:flex; align-items:baseline; justify-content:space-between; gap:4px; flex-wrap:wrap; font-size:13px }
.legend strong { font-weight:650; color:var(--vp-c-brand-1) }
.band { position:relative; display:flex; min-height:36px; border-radius:6px; background:var(--vp-c-bg); box-shadow:inset 0 0 0 1px var(--vp-c-divider) }
.band div { flex:0 1 0; min-width:0; display:grid; place-items:center; overflow:hidden; white-space:nowrap; font-size:clamp(11px,4cqi,14px); font-weight:600; line-height:1.4; transition:flex-grow .44s ease,background-color .35s ease,color .35s ease }
.band div:first-child { border-radius:6px 0 0 6px }
.band div:last-of-type { border-radius:0 6px 6px 0 }
.main { background:var(--vp-c-brand-3); color:#fff }
.alt { color:var(--blue); background:var(--sky) }
.warm { color:var(--amber); background:var(--sun) }
.gap { color:var(--vp-c-text-2); background:repeating-linear-gradient(135deg,transparent 0 6px,var(--vp-c-divider) 6px 7px) }
.off { color:var(--vp-c-text-2) }
i { position:absolute; top:-3px; bottom:-3px; width:2px; margin-left:-1px; background:var(--vp-c-text-1); transition:left .44s ease }
i::before { content:''; position:absolute; width:8px; height:8px; border-radius:50%; left:-3px; top:-2px; background:inherit }
@media (prefers-reduced-motion: reduce) { .band div,i { transition:none } }
</style>
