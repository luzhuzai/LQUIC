import { readFileSync } from 'node:fs'
import { defineLoader } from 'vitepress'

// Reuse quotations covered by the lesson tests. Never read the working Go tree.
const points: Record<string, [string, number, string]> = {
  sent: ['transport/connection.go', 1574, 'sendOnRouteLocked'],
  gap: ['recovery/recovery.go', 379, 'AppendAcknowledged'],
  threshold: ['transport/connection.go', 2630, 'handleAckLocked'],
  alarm: ['recovery/recovery.go', 727, 'OnLossDetectionTimeout'],
  late: ['transport/ack.go', 42, 'record'],
  repair: ['streams/streams.go', 319, 'ReadWithCredit'],
  done: ['recovery/recovery.go', 386, 'AppendAcknowledged']
}
type Point = {name: string, file: string, line: number, href: string, code: string}
export declare const data: Record<string, Point>

export default defineLoader({
  watch: '../../source/*.md',
  load(files) {
    const lessons = files.map(f => readFileSync(f,'utf8')).join('\n')
    const blocks = [...lessons.matchAll(/^\[internal\/([\w./-]+\.go) · L(\d+)–(\d+)\]\(([^#]+)#L\d+-L\d+\)\n\n~~~go\n([\s\S]*?)\n~~~/gm)]
    return Object.fromEntries(Object.entries(points).map(([id, [path,line,name]]) => {
      const block = blocks.find(([,file,a,b]) => path===file && line>=+a && line<=+b)
      if (!block) throw new Error('Missing Go excerpt for '+path+' line '+line)
      const code = block[5].split('\n')[line-Number(block[2])].trim()
      return [id,{ name, file:path.split('/').at(-1), line, href:block[4]+'#L'+line, code }]
    }))
  }
})
