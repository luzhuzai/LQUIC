// Structural parsing only. Never infer protected fields from ciphertext.
export function parseHeader(input, cidLength = 8) {
  const hex = input.replace(/\s/g, '').toLowerCase()
  if (!/^[0-9a-f]+$/.test(hex) || hex.length % 2) throw Error('请输入完整字节，使用两位十六进制表示每个字节。')
  const size = hex.length / 2
  if (size > 65535) throw Error('教学解析器仅处理 65535 字节以内的数据。')
  let pos = 0
  const fields = []
  function read(n, name) {
    if (pos + n > size) throw Error(name + ' 被截断，偏移 ' + pos + ' 处需 ' + n + ' 字节。')
    const start = pos
    pos += n
    const value = hex.slice(2 * start, 2 * pos)
    if (n) fields.push({ name, offset: n === 1 ? start : start + '–' + (pos - 1), value: value.length > 44 ? value.slice(0, 40) + '…' : value })
    return value
  }
  function variable(name) {
    if (pos === size) throw Error('缺少 ' + name)
    const n = 1 << (parseInt(hex.slice(pos * 2, pos * 2 + 2), 16) >> 6)
    const value = BigInt('0x' + read(n, name)) & ((1n << BigInt(n * 8 - 2)) - 1n)
    if (value > 65535n) throw Error(name + ' 超出输入所能容纳的长度。')
    fields.at(-1).value += ' → ' + value
    return Number(value)
  }
  function cid(name, n) {
    if (!Number.isInteger(n) || n < 0 || n > 20) throw Error('v1/v2 CID 长度应在 0 到 20 之间。')
    read(n, name)
  }
  const first = parseInt(read(1, '首字节'), 16)
  if (!(first & 128)) {
    cid('DCID', cidLength)
    if (pos >= size) throw Error('短头缺少受保护内容。')
    return { type: '短头候选 · 1-RTT', fields, note: '假定连接上下文给出的 DCID 长度正确。余下 ' + (size-pos) + ' 字节至数据报末尾，未解除保护。' }
  }
  const version = read(4, 'Version')
  const v1 = version === '00000001'
  const v2 = version === '6b3343cf'
  if (!v1 && !v2 && version !== '00000000') return { type: '未知版本', fields, note: '只读取版本字段，停止解释依赖版本的内容。' }
  for (const name of ['DCID', 'SCID']) {
    const n = parseInt(read(1, name + ' 长度'), 16)
    if (v1 || v2) cid(name, n)
    else read(n, name)
  }
  if (!v1 && !v2) {
    if (size === pos || (size - pos) % 4) throw Error('版本列表必须包含完整的四字节版本号。')
    const count = (size - pos) / 4
    read(size-pos, '版本列表')
    return { type:'版本协商', fields, note: count + ' 个版本号，未验证协商上下文。' }
  }
  const kind = (first >> 4) & 3
  const packet = (v1 ? ['Initial','0-RTT','Handshake','Retry'] : ['Retry','Initial','0-RTT','Handshake'])[kind]
  const type = (v1 ? 'v1 ' : 'v2 ') + packet
  if (packet === 'Retry') {
    if (size-pos <= 16) throw Error('Retry 缺少令牌或完整性标签。')
    read(size-pos-16, 'Retry Token')
    read(16, '完整性标签')
    return { type, fields, note: '未验证 Retry 完整性。' }
  }
  if (packet === 'Initial') read(variable('Token 长度'), 'Token')
  const length = variable('Length')
  if (pos+length > size) throw Error('首包声明共 ' + (pos+length) + ' 字节，输入只有 ' + size + ' 字节。')
  if (length < 20) throw Error('包号起点后不足 20 字节，无法取得头部保护样本。')
  const end = pos+length
  return { type, fields, end, note: '包号从偏移 ' + pos + ' 开始。首包 ' + end + ' 字节，余下 ' + (size-end) + ' 字节未解析。' }
}

export function ackModel(pns) {
  const ranges = []
  for (const pn of [...new Set(pns)].sort((a,b)=>b-a)) {
    const last = ranges.at(-1)
    if (last && last.lo === pn+1) last.lo = pn
    else ranges.push({lo: pn,hi: pn})
  }
  const bytes = []
  if (ranges.length) {
    const [top] = ranges
    bytes.push(2,top.hi,0,ranges.length-1,top.hi-top.lo)
    ranges.slice(1).forEach(({lo,hi},i)=>bytes.push(ranges[i].lo-hi-2,hi-lo))
  }
  // Lab packet numbers are 0..15, so every varint fits in one byte.
  return {ranges, hex:bytes.map(n=>n.toString(16).padStart(2,'0')).join(' ')}
}

export function lossModel(largest, elapsed, rtt) {
  const delay = Math.max(1,9*rtt/8)
  const byNumber = largest-3 >= 3
  const byTime = largest>3 && elapsed>=delay
  return { delay, byNumber, byTime, lost: byNumber || byTime }
}

export function advanceWindow(state, event) {
  // One step is a full round, in maximum-datagram units.
  if (event === 'loss') {
    const threshold = Math.max(2,state.window/2)
    return {window:threshold,threshold}
  }
  return {...state, window:state.window<state.threshold ? state.window*2 : state.window+1}
}

export function credit(a,b,stream,connection) {
  return Math.min(stream-a, connection-a-b)
}

// Second application-data RTT sample, confirmed handshake, max_ack_delay 25 ms.
// The first sample is 80 ms, giving a 40 ms initial variation.
export function secondSample(sample, delay) {
  const min = Math.min(80, sample)
  const capped = Math.min(25, delay)
  const applied = sample - min >= capped ? capped : 0
  const adjusted = sample - applied
  const smoothed = (7 * 80 + adjusted) / 8
  const variation = (3 * 40 + Math.abs(smoothed - adjusted)) / 4
  return { min, applied, adjusted, smoothed, variation }
}
