<script setup lang="ts">
import { computed, h, type VNode } from 'vue'
import FigurePlayer from './FigurePlayer.vue'
import { stories, type Topic } from './AppStories'

const props = defineProps<{kind:Topic}>()
const story = computed(() => stories[props.kind])

// A fixed grid keeps the event positions stable across steps and viewport sizes.
function plot(step: number) {
  const nodes: VNode[] = []
  const add = (tag:string, attrs:Record<string,unknown>, content?:string) =>
    nodes.push(h(tag, attrs, content))
  function label(x:number,y:number,value:string,style='') {
    add('text',{x,y:y+5,class:style},value)
  }
  function cell(x:number,y:number,w:number,value:string,tone='',height=30) {
    add('rect',{x,y,width:w,height,rx:5,class:tone})
    if (value) label(x+w/2,y+height/2,value,tone)
  }
  function line(x:number,y:number,X:number,Y:number,tone='') {
    add('path',{d:'M'+x+' '+y+' L'+X+' '+Y,class:[tone,{moving:step>0&&['on','warn'].includes(tone)}],pathLength:1})
  }
  function arrow(x:number,y:number,X:number,Y:number,tone='on') {
    line(x,y,X,Y,tone)
    const a=Math.atan2(Y-y,X-x)
    for(const sign of [-1,1]) line(X,Y,X-6*Math.cos(a+sign*.56),Y-6*Math.sin(a+sign*.56),tone)
  }
  function strip(y:number,values:string[],focus:(i:number)=>string, left=4,width=300) {
    const w=width/values.length
    values.forEach((v,i)=>cell(left+i*w+1.5,y,w-3,v,focus(i)))
  }
  const s=step
  const ready=(i:number)=>i<=s?'on':''
  switch(props.kind) {
    case 'comparison':
      label(50,11,'HTTP/2 · TCP')
      label(235,11,['共享字节序列','B 等待交付','B 可以交付'][s],s===1?'warn':'on')
      strip(31,['A₁',s<2?'缺口':'A₂','B · abc'],i=>i===1&&s<2?'warn':i===2&&s<2?'':'on')
      line(8,69,300,69)
      label(53,94,'HTTP/3 · 流 0')
      label(238,94,'流 4')
      strip(112,['A₁',s<2?'缺口':'A₂','B · abc'],i=>i===1&&s<2?'warn':i===2&&s===0?'':'on')
      line(8,150,194,150)
      line(214,150,300,150,s>0?'on':'')
      break
    case 'control':
      strip(16,['00','04','03','01','40','40'],i=>[0,1,1,2,3,3][i]===s?'on':'')
      ;['控制流','设置帧','ID 1','64'].forEach((t,i)=>{
        const x=[29,104,179,254][i]
        arrow(x,49,x,73,ready(i))
        label(x,87,t,ready(i))
      })
      cell(10,115,288,s===3?'对端编码器 · 最大容量 64 B':'等待解析设置值',s===3?'on':'')
      break
    case 'fields':
      ;['POST','https','example.org','/submit'].forEach((v,i)=>{
        const y=5+i*39
        cell(5,y,116,v,ready(i))
        arrow(129,y+15,176,y+15,ready(i))
        cell(184,y,119,[':method',':scheme',':authority',':path'][i],ready(i))
      })
      break
    case 'qpack':
      label(62,13,'流 4 · 字段段')
      strip(30,['03','81','10','11'],i=>s===0?i<2?'on':'':s===3&&i>=2?'on':'')
      label(231,13,'需要插入 2 项')
      cell(4,76,139,'#0  :authority',ready(1))
      cell(165,76,139,'#1  :path',ready(2))
      if(s===3) { arrow(190,60,91,76); arrow(265,60,265,76) }
      label(68,134,'插入 '+Math.min(s,2)+' / 2','on')
      cell(143,119,161,['等待插入','还缺第 2 项','可以解码','确认流 4 · 84'][s],s<2?'warn':'on')
      break
    case 'messages':
      label(45,13,'请求正文')
      label(241,13,[3,3,8195,8195][s]+' B','on')
      cell(6,31,70,'abc','on')
      cell(82,31,220,'8192 B',ready(2))
      arrow(41,64,41,97,ready(1))
      arrow(82,94,148,65,ready(2))
      arrow(231,64,231,97,ready(3))
      cell(6,101,70,'ready',ready(1))
      cell(82,101,220,'回显 8192 B',ready(3))
      label(45,149,'响应正文')
      label(241,149,[0,5,5,8197][s]+' B','on')
      break
    case 'server':
      label(62,13,'三个请求')
      label(229,13,'处理名额 × 1')
      ;['/hold','/blocked','/next'].forEach((name,i)=>{
        const y=32+i*44
        const active=i===0?s<2:i===2?s===3:s===1
        const tone=active?i===1?'warn':'on':''
        cell(4,y,98,name,tone)
        if(active) arrow(110,y+15,155,91,tone)
      })
      cell(164,66,138,['/hold','/hold','空闲','/next'][s],s===2?'':'on',50)
      if(s===1) label(233,140,'拒绝 /blocked','warn')
      break
    case 'client':
      cell(4,9,100,'A · /0',s<3?'on':'')
      cell(204,9,100,'B · /1',s===1||s===2||s===3?'on':'')
      arrow(54,42,110,75,s<3?'on':'')
      arrow(254,42,198,75,s>=1&&s<4?'on':'')
      cell(56,79,196,s<2?'同一拨号 · 等待 ready':'同一连接 · 已就绪','on')
      label(66,141,'users = '+[1,2,2,1,0][s])
      strip(125,['A','B'],i=>i===0?s<3?'on':'':s>=1&&s<4?'on':'',134,165)
      break
    case 'cancel':
      label(40,12,'客户端')
      label(268,12,'服务端')
      line(39,30,39,155)
      line(269,30,269,155)
      arrow(39,48,269,48,'on')
      label(154,33,'/wait · 等待结果')
      arrow(39,95,269,95,s>0?'warn':'')
      label(154,79,s===0?'请求仍在执行':'停止接收响应',s>0?'warn':'')
      arrow(269,143,39,143,ready(2))
      label(154,127,s<2?'另一条请求流':'/ok · 读回 ok',ready(2))
      break
    case 'drain':
      label(154,11,s?'GOAWAY · 边界 4':'原连接 · 已接纳流 0')
      strip(36,['流 0','流 4','流 8'],i=>i?s?'warn':'':'on')
      if(s) line(104,22,104,154,'warn')
      arrow(54,72,54,109,ready(2))
      cell(4,114,93,s>=2?'delivered':'处理中','on')
      arrow(203,72,203,109,ready(3))
      cell(116,114,187,s>=3?'新连接 · 新请求':s?'不再接纳':'待处理',s===3?'on':s?'warn':'')
      break
    case 'lb':
      label(69,13,['Retry','Initial','轮换 1','轮换 5'][s]+' · CID')
      strip(31,['30',['cb e4', '98 8d', '83 58', '4b 10'][s],['… 17 73', '… 8e 46', '… 97 7b', '… 2a b1'][s]],i=>i?'':'on')
      arrow(154,65,154,82)
      cell(70,86,168,'解码 · 服务器 01','on')
      arrow(70,101,44,129)
      line(238,101,264,129)
      label(50,142,'A · 01','on')
      label(259,142,'B · 02')
      break
    case 'multipath': {
      const t=[0,15,60][s],x=102+t*3.1
      label(56,12,'到达时间')
      ;[0,15,60].forEach(ms=>label(102+ms*3.1,12,''+ms))
      ;[60,15].forEach((ms,i)=>{
        const y=47+i*39
        label(45,y,'路径 '+i+' · #10')
        line(102,y,288,y)
        line(102,y,Math.min(x,102+ms*3.1),y,'on')
        add('circle',{cx:Math.min(x,102+ms*3.1),cy:y,r:6,class:'spot'})
      })
      line(x,27,x,101,'dash')
      strip(118,['前 1000 B','后 1000 B'],i=>i===0?s>=2?'on':'warn':s===1?'wait':s>1?'on':'')
      break
    }
    case 'datagram': {
      const w=[97,96,95][s]
      strip(9,['31','40 61', ['无','03','40 40'][s], w+' B'],i=>i===2?'on':'')
      ;['类型','长度','关联','应用'].forEach((v,i)=>label(41+75*i,58,v))
      strip(77,['1 B','2 B',s+' B',w+' B'],i=>i>1?'on':'')
      line(9,121,299,121)
      line(9,114,9,121)
      line(299,114,299,121)
      label(154,142,'帧长合计 100 B','on')
      break
    }
    case 'reset':
      label(66,14,'应用数据偏移')
      label(245,14,'最终大小 12')
      strip(38,'head-and-end'.split(''),i=>s===0?'':i<4?'on':'warn')
      if(s>=1) line(104,28,104,100,'on')
      if(s>=2) line(110,52,299,52,'warn')
      label(54,90,'保留 4 B',ready(1))
      label(203,90,'后 8 B 可放弃',s?'warn':'')
      if(s===3) strip(117,['前缀 3 B','head 4 B','其余 8 B'],i=>i<2?'on':'')
      else cell(27,117,254,s?'重置 · 错误码 42':'写入 12 个字节',s?'warn':'')
      break
    case 'webtransport':
      label(68,14,'写入目标 224 B')
      label(247,14,'每格 32 B')
      strip(36,['1','2','3','4','5','6','7'],i=>i<[1,1,2,7][s]?'on':'')
      if (s===1) line(47,31,47,79,'warn')
      arrow(28,70,28,104,ready(2))
      if(s>=2)arrow(65,104,65,70)
      label(190,87,['初始额度 32 B','等待额外额度','接收端读取','写入并读回 224 B'][s],s===1?'warn':'on')
      cell(5,114,298,'接收端 · '+['尚未读取','尚未读取','补充额度','核对完整正文'][s],ready(2))
      break
    case 'moq':
      cell(5,8,92,'别名 42','on')
      arrow(100,23,119,23,ready(1))
      cell(124,8,60,'中继',ready(1))
      arrow(189,23,208,23,ready(2))
      cell(212,8,91,'下游别名',ready(2))
      label(154,61,'轨道 demo / video')
      label(154,94,s<3?'先收到 · newest':s===3?'按位置排列的缓存':'FETCH · 按组降序')
      strip(115,s<3?['待接收','待接收','(2, 3)']:s===4?['(2, 3)','(1, 5)','(1, 8)']:['(1, 5)','(1, 8)','(2, 3)'],i=>
        i===(s===4?0:2)?'on':s>=3?'wait':'')
      break
    case 'status':
      label(154,11,'draft-22 · 长度固定为两字节')
      strip(27,['10','00','02','00','0a'],i=>i===1||i===2?'on':'')
      label(154,80,s===0?'同一条 GOAWAY，超时 10 ms':s===1?'draft-23 · 长度为一个字节':'旧解析器读到 02 00 → 512',s===2?'warn':'')
      strip(104,['10','02','00','0a'],i=>s===2&&[1,2].includes(i)?'warn':s===1&&i===1?'on':'')
      if(s===2) line(83,144,225,144,'warn')
      break
  }
  return h('svg',{viewBox:'0 0 308 162',role:'img','aria-label':story.value.steps[step].text},nodes)
}
const Scene = ({step}:{step:number})=>plot(step)
</script>

<template>
  <FigurePlayer :title="story.title" :steps="story.steps" v-slot="{ step }">
    <div class="app-plot"><Scene :step="step" /></div>
  </FigurePlayer>
</template>

<style scoped>
.app-plot {
  --ink:var(--vp-c-text-2);
  --tint:var(--vp-c-brand-1);
  --warning:var(--vp-c-warning-1);
}
.app-plot :deep(svg) {width:100%; max-width:460px; margin:auto; display:block}
.app-plot :deep(text) {
  fill:var(--ink); text-anchor:middle; font-size:13.8px; font-weight:550;
  font-family:var(--vp-font-family-base); font-variant-numeric:tabular-nums;
}
.app-plot :deep(path), .app-plot :deep(rect) {
  fill:var(--vp-c-bg); stroke:var(--vp-c-divider); stroke-width:1.4; stroke-linecap:round;
  transition:stroke .3s,fill .3s,d .55s;
}
.app-plot :deep(path.on), .app-plot :deep(path.warn) {stroke-width:2.1}
.app-plot :deep(path.on),.app-plot :deep(rect.on) {stroke:var(--tint)}
.app-plot :deep(rect.on) {fill:color-mix(in srgb,var(--tint) 12%,var(--vp-c-bg))}
.app-plot :deep(rect.wait) {fill:var(--vp-c-bg); stroke:var(--ink); stroke-dasharray:3 4}
.app-plot :deep(path.warn), .app-plot :deep(rect.warn) {stroke:var(--warning)}
.app-plot :deep(rect.warn) {fill:var(--vp-c-warning-soft)}
.app-plot :deep(text.on), .app-plot :deep(.spot) {fill:var(--tint); transition:cx .55s}
.app-plot :deep(text.warn) {fill:var(--warning)}
.app-plot :deep(path.dash) {stroke:var(--ink); stroke-dasharray:3 3}
.app-plot :deep(path.moving) {animation:trace-in .5s ease-out both; stroke-dasharray:1}
@keyframes trace-in {from {stroke-dashoffset:1} to {stroke-dashoffset:0}}
@media (prefers-reduced-motion:reduce) {
  .app-plot :deep(*) {transition:none!important;animation:none!important}
}
</style>
