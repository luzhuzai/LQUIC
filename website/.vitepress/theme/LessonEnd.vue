<script setup lang="ts">
import { computed } from 'vue'
import Giscus from '@giscus/vue'
import { useData, withBase } from 'vitepress'
import { chapters, repo } from '../course'
import { useProgress } from './progress'
const { page, theme, isDark } = useData()
const { completed, toggle } = useProgress()
const chapter = computed(() => chapters.find(c => c.link + '.md' === '/' + page.value.relativePath))
</script>
<template>
  <section v-if="chapter" class="lesson-end">
    <button class="primary" :aria-pressed="completed.includes(chapter.id)" @click="toggle(chapter.id)">
      {{ completed.includes(chapter.id) ? '✓ 已学完 · 撤销' : '标记本章已学完' }}
    </button>
    <a :href="withBase('/#' + chapter.folder)" target="_self">查看学习进度</a>
    <h2>本章讨论</h2>
    <p v-if="theme.discussions">使用 GitHub 账号参与，或<a :href="repo + '/discussions'">进入讨论区</a>。</p>
    <p v-else>章节评论尚未开放。你可以在<a :href="repo + '/issues'">项目 Issues</a> 提问或<a :href="withBase('/community.html')">参与教程共建</a>。</p>
    <Giscus v-if="theme.giscus" :key="chapter.id"
      repo="luzhuzai/LQUIC" :repo-id="theme.giscus.repoId" :category-id="theme.giscus.categoryId"
      mapping="specific" :term="'lquic-' + (chapter.folder === 'basics' ? 'basics-' : '') + chapter.id" strict="1" reactions-enabled="1"
      lang="zh-CN" :theme="isDark ? 'dark' : 'light'" loading="lazy" />
  </section>
</template>
