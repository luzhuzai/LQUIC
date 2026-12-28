// Expand a standalone @[go](relative/file.go:10-20) into a reviewable,
// pinned quote. Existing quotations stay untouched and are checked by npm test.
import { execFileSync } from 'node:child_process'
import { readFileSync, writeFileSync } from 'node:fs'
import { chapters } from '../.vitepress/course.ts'

const revision = 'f22c3da2f6179b71d7d61dfa765c130b24fd5639'
const cache = new Map()
let count = 0
function expand(_, path, from, to) {
  if (!cache.has(path)) {
    const text = execFileSync('git', ['show', revision + ':' + path], {encoding: 'utf8'})
    cache.set(path, text.trimEnd().split('\n'))
  }
  const lines = cache.get(path).slice(+from - 1, +to)
  if (+from < 1 || +from > +to || lines.length !== +to - +from + 1) throw Error('Invalid range ' + _)
  const indent = Math.min(...lines.filter(line=>line.trim()).map(line=>line.match(/^\s*/)[0].length))
  const link = 'https://github.com/luzhuzai/LQUIC/blob/' + revision + '/' + path + '#L' + from + '-L' + to
  count++
  return '['+path+' · L'+from+'–'+to+']('+link+')\n\n~~~go\n'+lines.map(line=>line.slice(indent)).join('\n')+'\n~~~'
}

for (const chapter of chapters) {
  const file = '.' + chapter.link + '.md'
  const old = readFileSync(file,'utf8')
  const md = old.replace(/^@\[go\]\(([\w./-]+\.go):(\d+)-(\d+)\)[ \t]*$/gm, expand)
  if (old !== md) writeFileSync(file,md)
}
console.log('Expanded',count,'Go excerpts')
