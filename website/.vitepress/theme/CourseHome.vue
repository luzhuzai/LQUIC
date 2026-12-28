<script setup lang="ts">
import { computed, onMounted, onUnmounted, ref } from 'vue'
import { withBase } from 'vitepress'
import { parts, chapters, repo } from '../course'
import { useProgress } from './progress'
const { completed } = useProgress()
const count = computed(() => chapters.filter(c => completed.value.includes(c.id)).length)
const next = computed(() => chapters.find(c => !completed.value.includes(c.id)))
const section = ref(parts[0])
function fromHash() {
  section.value = parts.find(p => p.folder === location.hash.slice(1)) || parts[0]
}
onMounted(() => { fromHash(); window.addEventListener('hashchange', fromHash) })
onUnmounted(() => window.removeEventListener('hashchange', fromHash))
function choose(part: typeof parts[number]) {
  section.value = part
  history.replaceState(history.state, '', '#' + part.folder)
}
const overviews: Record<string,string> = {
  basics: '从打开一张网页开始。沿着浏览器发出的五个请求，分清连接、流与字节，再动手运行 LQUIC。',
  core: '从一段报文读出帧边界，再沿着握手、确认与恢复，推演一条连接怎样传完数据、迁移和关闭。',
  source: '把协议里的每个动作对应到 Go 函数。先驱动两个端点，再跟踪两字节数据从写入到读出的过程。',
  http3: '把一次 HTTP 请求拆成控制信息、头部和正文，跟到服务端处理，再看请求取消与连接关闭如何配合。',
  experiments: '改变一次握手、一个字段或一次包的到达顺序。先预测结果，再用模拟器和抓包样本核对。',
  performance: '从一次 UDP 调用的成本开始，测量分配与 CPU，再看负载、调速和网络干扰怎样影响结果。',
  frontier: '沿着连接路由、多路径与消息交付的需求，读到浏览器会话和媒体传输，最后核对规范与实现版本。'
}
const paths = {
  compass: 'M12 2a10 10 0 1 0 .01 0M16 8l-2.6 5.4L8 16l2.6-5.4Z',
  layers: 'M3 7h18v4H3zM3 15h7v4H3zM14 15h7v4h-7zM7 7V4h10v3',
  signal: 'M3 8q9-8 18 0M6 12q6-6 12 0M9 16q3-3 6 0M12 20h.01',
  stack: 'm2 7 10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  box: 'm3 7 9-5 9 5v10l-9 5-9-5ZM3 7l9 5 9-5M12 12v10M7.5 4.5l9 5',
  branch: 'M6 3v12M6 15a3 3 0 1 0 .01 0M18 3a3 3 0 1 0 .01 0M6 15q12 0 12-6',
  book: 'M12 6Q7 3 2 5v14q5-2 10 1 5-3 10-1V5q-5-2-10 1v14'
}
</script>
<template>
  <main class="learn">
    <section class="hero">
      <div class="shell">
        <img class="scenery" :src="withBase('/summit.svg')" alt="" fetchpriority="high" />
        <div class="intro">
          <div class="eyebrow"><span></span> LQUIC LEARN</div>
          <h1>从零理解 <em>QUIC</em></h1>
          <p>跟着开源 Go 协议栈 LQUIC，读懂协议原理，<br class="wide" />走进真实源码，亲手验证每一次传输。</p>
          <div class="actions">
            <a class="primary" :href="withBase((next || chapters[0]).link + '.html')">
              {{ count === 0 ? '开始学习' : next ? '继续学习' : '重新阅读' }}
              <svg viewBox="0 0 24 24"><path d="M4 12h16m-7-7 7 7-7 7"/></svg>
            </a>
            <a :href="repo" target="_blank" rel="noopener">
              <svg viewBox="0 0 24 24"><path d="m7 7-5 5 5 5m10-10 5 5-5 5M14 4l-4 16"/></svg>项目源码
            </a>
          </div>
        </div>
      </div>
    </section>
    <section class="shell lessons" id="catalog">
      <div class="section-head">
        <h2>学习路线</h2>
        <div class="status" title="学习进度保存在当前浏览器">
          <span>学习进度　{{ count }} / {{ chapters.length }}</span>
          <progress :value="count" :max="chapters.length" aria-label="学习进度"></progress>
        </div>
      </div>
      <nav class="course-picker" aria-label="选择课程部分">
        <button v-for="(part,i) in parts" :key="part.folder" :id="part.folder" @click="choose(part)"
          :aria-pressed="section.folder===part.folder">{{['协议基础','核心原理','源码解析','HTTP/3','实验与可视化','性能实践','前沿协议'][i]}}</button>
      </nav>
      <div class="section-head">
        <h2 class="current-part"><span>{{section.label}}</span>{{section.title}}<small>{{section.items.length}} 章</small></h2>
      </div>
      <p class="overview">{{overviews[section.folder]}}</p>
      <ol>
        <li v-for="c in section.items" :key="c.id">
          <a :href="withBase(c.link + '.html')">
            <span class="no">{{ c.number }}</span>
            <span :class="['lesson-icon',c.icon]"><svg viewBox="0 0 24 24"><path :d="paths[c.icon]"/></svg></span>
            <div><h3>{{ c.title }}</h3><p>{{ c.summary }}</p></div>
            <span v-if="completed.includes(c.id)" class="finished">✓ 已学完</span>
            <span v-else-if="c.id === 'tcp' || c.id === 'source-retransmit' || c.folder === 'experiments'" class="lab-tag">交互实验</span>
            <svg class="chevron" viewBox="0 0 24 24"><path d="m9 6 6 6-6 6"/></svg>
          </a>
        </li>
      </ol>
    </section>
  </main>
</template>
