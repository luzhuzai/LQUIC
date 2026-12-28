<script setup lang="ts">
defineProps<{
  left: string; right: string; step: number
  rows: [text: string, toLeft?: boolean, localOnly?: boolean][]
}>()
</script>

<template>
  <div class="route">
    <div class="ends"><strong>{{left}}</strong><strong>{{right}}</strong></div>
    <div class="rail">
      <div v-for="([label,reverse,local], i) in rows" :key="i" class="segment"
        :class="{ reverse, local, current:step===i, future:step<i }">
        <span>{{label}}</span><b v-if="!local"/><i v-if="step===i && !local"/>
      </div>
    </div>
  </div>
</template>

<style scoped>
.route { font-size:13px }
.ends { display:flex; justify-content:space-between; margin-bottom:3px }
.ends strong { min-width:62px; text-align:center; padding:4px 8px; border-radius:8px; background:var(--vp-c-bg); border:1px solid var(--vp-c-divider) }
.rail { margin-inline:31px; padding:2px 0 14px; border-inline:1px dashed var(--vp-c-text-3) }
.segment { position:relative; color:var(--vp-c-brand-1); height:39px; display:grid; align-content:end; text-align:center; transition:color .22s,opacity .22s }
.segment.reverse { color:var(--blue) }
.segment.local { text-align:right; align-content:center; justify-content:end }
.local span { padding:3px 8px; border-radius:6px; background:var(--sky) }
.segment span { font:600 clamp(11px,4.2cqi,13px)/1.5 var(--vp-font-family-mono); padding-bottom:3px; overflow-wrap:normal }
.segment b { height:2px; background:currentColor }
.segment b::after { content:''; position:absolute; bottom:-3px; inset-inline-end:0; width:8px; height:8px; border-top:2px solid; border-right:2px solid; transform:rotate(45deg) }
.segment.reverse b::after { inset-inline-start:0; transform:rotate(-135deg) }
.future { color:var(--vp-c-text-3)!important; opacity:.65 }
.current i { position:absolute; bottom:-4px; left:calc(100% - 5px); width:10px; height:10px; background:currentColor; border-radius:3px; box-shadow:0 0 0 4px color-mix(in srgb,currentColor 15%,transparent); animation:send .9s ease-in-out }
.reverse i { left:-5px; animation-name:reply }
@keyframes send { from { left:-5px } }
@keyframes reply { from { left:calc(100% - 5px) } }
@media (prefers-reduced-motion:reduce) { .segment {transition:none} .current i {animation:none} }
</style>
