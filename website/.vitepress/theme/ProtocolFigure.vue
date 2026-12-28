<script setup>
import {computed, onUnmounted, ref} from 'vue'
const props=defineProps({kind:String})
const diagrams={
  echo:['客户端','服务端',[
    ['DATAGRAM · telemetry','客户端发送一条消息，随后等待同一连接上的响应。'],
    ['DATAGRAM · echo: telemetry','服务端回送加了前缀的消息。本例收到回复后才进入开流步骤。',true],
    ['STREAM · reliable stream payload','客户端在双向流上写入正文并结束写方向。'],
    ['STREAM · 回显与 FIN','服务端把读到的字节写回另一方向，复制完成后关闭写方向。',true]
  ]],
  handshake:['客户端','服务端',[
    ['Initial · ClientHello','提出密钥交换参数、ALPN 和 QUIC 传输参数。'],
    ['Initial · ServerHello','双方可据此派生握手密钥。',true],
    ['Handshake · 证书与 Finished','服务端的加密扩展、证书与签名等消息可以跨包发送。',true],
    ['Handshake · Finished','客户端验证服务端并发送 Finished，服务端验证后确认握手。'],
    ['1-RTT · HANDSHAKE_DONE','服务端发出确认通知，客户端收到即可确认握手。',true]
  ]],
  path:['验证方','新地址',[
    ['受保护包','先验证包，再判断是否要验证此地址。',true],
    ['PATH_CHALLENGE · X','在待验证路径发送随机挑战值 X。'],
    ['PATH_RESPONSE · X','响应回显 X，匹配未完成的挑战。',true],
    ['后续业务数据','本例验证成功并在新路径继续传输。']
  ]],
  http:['客户端','服务端',[
    ['HEADERS + abc','客户端发送请求头和首段正文，暂不结束上传。'],
    ['103 · Early Hints','这里只是信息响应。',true],
    ['200 + ready','最终响应头与首段响应正文先送达。',true],
    ['余下正文 + 尾部字段','客户端收到反馈后完成上传。'],
    ['回显 + 尾部字段','服务端写回余下数据并结束响应。',true]
  ]]
}
const diagram=computed(()=>diagrams[props.kind])
const rows=computed(()=>diagram.value[2])
const current=ref(0), playing=ref(false)
let timer
function pause(){clearInterval(timer); playing.value=false}
function advance(){if(current.value<rows.value.length-1) current.value++
  if(current.value===rows.value.length-1) pause()}
function play(){
  if(playing.value) return pause()
  if(current.value===rows.value.length-1) current.value=0
  playing.value=true
  timer=setInterval(advance,1900)
}
onUnmounted(pause)
</script>
<template>
  <figure v-if="kind==='packet'" class="diagram outer">
    UDP 数据报
    <div class="inside">QUIC 包 · PN 42
      <div class="ribbon"><span>短头</span><span>ACK</span><span>STREAM · 0</span><span>STREAM · 4</span></div>
    </div>
    <figcaption>解密后的逻辑分层，省略认证标签。色块宽度不代表字节数。</figcaption>
  </figure>
  <figure v-else-if="!diagram" class="diagram">
    <div class="ribbon" v-if="kind==='stack'"><span>HTTP/3</span><span>流与连接</span><span>组帧与保护</span><span>UDP 端点</span></div>
    <div class="ribbon" v-else><span>ReadDatagram</span><span>CID 路由</span><span>验证与解包</span><span>分派帧</span></div>
    <figcaption>{{kind==='stack'?'一个发送方向的分层示意，应用也可以直接使用 QUIC 流。':'接收方向的主要步骤。输入缓冲归还后，继续持有的字节要有独立生命周期。'}}</figcaption>
  </figure>
  <figure v-else class="diagram sequence">
    <div class="peers"><b>{{diagram[0]}}</b><b>{{diagram[1]}}</b></div>
    <button v-for="([title,desc,reverse],i) in rows" :key="title" class="flight"
      :aria-pressed="current===i" :class="{reverse}" @click="pause();current=i">
      {{title}}
      <svg viewBox="0 0 300 12" preserveAspectRatio="none" aria-hidden="true">
        <path d="M0 6 H297 L289 1 M297 6 L289 11" fill="none" stroke="currentColor" stroke-width="1.5"/>
      </svg><i v-if="i===current" :key="i"></i>
    </button>
    <div class="caption" aria-live="polite">{{current+1}} / {{rows.length}}　{{rows[current][1]}}</div>
    <div class="tools">
      <button @click="play">{{playing?'暂停':current===rows.length-1?'重新播放':'播放'}}</button>
      <button :disabled="!current" @click="pause();current--">上一步</button>
      <button :disabled="current===rows.length-1" @click="pause();advance()">下一步</button>
    </div>
  </figure>
</template>
