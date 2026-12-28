import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { ackModel, lossModel, credit, advanceWindow, parseHeader, secondSample } from '../.vitepress/theme/models.mjs'
import vectors from '../.vitepress/theme/vectors.json' with { type: 'json' }

test('RTT lab caps ACK delay after handshake confirmation and guards the minimum', () => {
  assert.deepEqual(secondSample(106,10), {min:80,applied:10,adjusted:96,smoothed:82,variation:33.5})
  assert.equal(secondSample(84,10).applied,0)
  assert.equal(secondSample(120,45).smoothed,81.875)
  assert.equal(secondSample(70,10).min,70)
  assert.equal(secondSample(70,10).applied,0)
})

test('RFC 9001 / 9369 examples match both UDP payloads in the downloadable PCAP', () => {
  const data = readFileSync(new URL('../public/initial-vectors.pcap', import.meta.url))
  assert.equal(data.readUInt32LE(0), 0xa1b2c3d4)
  let offset = 24
  for (const [version, input] of Object.entries(vectors)) {
    const length = data.readUInt32LE(offset + 8)
    offset += 16
    assert.equal(data.readUInt16BE(offset + 38), 1208)
    assert.equal(data.subarray(offset+42,offset+length).toString('hex'),input)
    offset += length
    const result = parseHeader(input)
    assert.equal(result.type, version+' Initial')
    assert.equal(result.end,1200)
    assert.equal(result.fields.find(x=>x.name==='DCID').value,'8394c8f03e515708')
    assert.match(result.note,/偏移 18/)
  }
  assert.equal(offset,data.length)
})

test('header boundaries, version-dependent types, malformed and incomplete inputs', () => {
  assert.match(parseHeader(vectors.v1+vectors.v2).note,/余下 1200/)
  assert.equal(parseHeader('80 00000000 00 00 00000001').type,'版本协商')
  assert.equal(parseHeader('c0 12345678').type,'未知版本')
  assert.equal(parseHeader('c0 6b3343cf 00 00 01'+'00'.repeat(16)).type,'v2 Retry')
  assert.equal(parseHeader('d0 00000001 00 00 14'+'aa'.repeat(20)).type,'v1 0-RTT')
  assert.equal(parseHeader('40'+'00'.repeat(30),0).fields.length,1)
  assert.throws(()=>parseHeader('40',21))
  for (const input of ['x', '1','c0 00000001 15', '80 00000000 00 00 ff','c0 00000001 00 00 ff ff ff ff ff ff ff ff']) {
    assert.throws(()=>parseHeader(input))
  }
  for (let size=0;size<1200;size++) assert.throws(()=>parseHeader(vectors.v1.slice(0,size*2)))
})

test('ACK range round trip for every nonempty subset of the 16 lab packet numbers', () => {
  assert.equal(ackModel([]).hex,'')
  assert.equal(ackModel([7,9,10,3,4,2,9]).hex,'02 0a 00 02 01 00 00 01 02')
  for (let mask=1;mask<65536;mask++) {
    const pns=[]
    for (let i=0;i<16;i++) if (mask & (1<<i)) pns.push(i)
    const [type,largest,delay,count,first,...rest]=Buffer.from(ackModel(pns).hex.replaceAll(' ',''),'hex')
    assert.equal(type,2)
    assert.equal(delay,0)
    assert.equal(rest.length,count*2)
    let high=largest, low=high-first, decoded=0
    for(let r=0;r<=count;r++){
      if (r) {
        high=low-rest[2*r-2]-2
        low=high-rest[2*r-1]
      }
      assert.ok(low>=0)
      for(let pn=low;pn<=high;pn++) decoded |= (1<<pn)
    }
    assert.equal(decoded,mask)
  }
})

test('loss needs later ACK evidence, with inclusive time and number thresholds', () => {
  assert.equal(lossModel(2,300,80).lost,false)
  assert.equal(lossModel(5,89,80).lost,false)
  assert.equal(lossModel(5,90,80).byTime,true)
  assert.equal(lossModel(6,40,80).byNumber,true)
})

test('independent flow limits and round-based congestion model', () => {
  assert.equal(credit(80,50,160,150),20)
  assert.equal(credit(80,50,160,300),80)
  assert.equal(credit(100,50,100,300),0)
  let state={window:10,threshold:Infinity}
  const sizes=['ack','ack','loss','ack'].map(event=>(state=advanceWindow(state,event)).window)
  assert.deepEqual(sizes,[20,40,20,21])
  for(let i=0;i<5;i++) state=advanceWindow(state,'loss')
  assert.equal(state.window,2)
})

test('Go trace and interactive ACK and loss lessons share the same six packets', () => {
  const trace = JSON.parse(readFileSync('.vitepress/theme/trace.json', 'utf8'))
  const gap = trace.timer[1]
  const ack = ackModel([1,2,4,5])
  assert.equal(ack.hex, '02 05 00 01 01 00 01')
  assert.equal(ackModel([1,2,3,4,5]).hex, '02 05 00 00 04')
  assert.deepEqual(gap.Ranges, ack.ranges.map(({lo,hi}) => '['+lo+','+hi+']'))
  assert.equal(gap.Read, 'ABCD')
  assert.equal(gap.Buffered, 4)
  assert.equal(gap.Flight, 48)
  for (const [mode, rows] of Object.entries(trace)) {
    assert.deepEqual(rows[1], gap)
    const last = rows.at(-1)
    assert.equal(last.Read, 'ABCDEFGHIJKL')
    assert.equal(last.Lost, mode === 'reorder' ? 0 : 1)
    for (const key of ['Flight', 'Pending', 'Buffered']) assert.equal(last[key], 0)
    for (const {Read,Buffered} of rows) {
      assert.ok(last.Read.startsWith(Read))
      assert.ok(Read.length + Buffered <= last.Read.length)
    }
  }
  assert.equal(lossModel(5, 89, gap.TimeMS).lost, false)
  assert.equal(lossModel(5, trace.timer[2].TimeMS, gap.TimeMS).byTime, true)
  assert.equal(lossModel(6, trace.threshold[2].TimeMS, 85).byNumber, true)
  assert.equal(trace.threshold[2].Pending, 1)
  assert.equal(trace.threshold[2].Flight, 0)
  assert.equal(trace.timer[2].Pending, 0)
  assert.equal(trace.timer[2].Flight, 48)
})

test('the 89/90 ms excerpt is executable code from the downloadable trace', () => {
  const page = readFileSync('source/retransmit.md','utf8')
  const snippet = page.match(/~~~go\n(time\.Sleep\(9 [\s\S]*?)\n~~~/)[1]
  const file = readFileSync('public/testdata/trace_test.go','utf8')
  assert.ok(file.replace(/^\t{5}/gm,'').includes(snippet))
})
