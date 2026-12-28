<script setup lang="ts">
import { computed } from 'vue'
import { useData, withBase } from 'vitepress'
import { parts, chapters } from '../course'

const { page } = useData()
const index = computed(()=>chapters.findIndex(c=>c.link+'.md'==='/'+page.value.relativePath))
const current = computed(()=>chapters[index.value])
const part = computed(()=>parts.find(p=>p.folder===current.value?.folder))
function showDiagram() {
  const target = document.querySelector<HTMLElement>('.vp-doc :is(.lesson-player,.sequence,.lab,.replay)')
  if (!target) return
  target.tabIndex=-1
  target.focus({ preventScroll:true })
  target.scrollIntoView({ block:'start', behavior:matchMedia('(prefers-reduced-motion:reduce)').matches?'instant':'smooth' })
}
</script>

<template>
  <nav v-if="part && current" aria-label="本课位置" class="position">
    <!-- Use native navigation when leaving the document layout. VitePress 1.6
         can otherwise run a pending scroll callback on the unmounted outline. -->
    <a :href="withBase('/#'+part.folder)" target="_self">{{part.title}}</a>
    <span>{{current.number}} / {{part.items.length}}</span>
    <button @click="showDiagram">看图解 ↓</button>
  </nav>
</template>
<style scoped>
.position { display:flex; align-items:center; gap:12px; font-size:13px; color:var(--vp-c-text-2); margin-bottom:12px }
.position a,.position button { color:var(--vp-c-brand-1); font-weight:600 }
.position span { font:12px var(--vp-font-family-mono); padding-left:12px; border-left:1px solid var(--vp-c-divider) }
.position button { margin-left:auto; padding:4px 2px }
.position button:hover,.position a:hover { text-decoration:underline }
</style>
