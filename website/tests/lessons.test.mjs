import {test} from 'node:test'
import assert from 'node:assert/strict'
import {readFileSync,readdirSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {chapters,parts} from '../.vitepress/course.ts'

const revision='f22c3da2f6179b71d7d61dfa765c130b24fd5639'
const text = chapter => readFileSync('.'+chapter.link+'.md','utf8')

test('all lessons are reachable and discussion keys are unique',()=>{
  assert.equal(new Set(chapters.map(c=>c.id)).size,chapters.length)
  for(const section of parts){
    const actual=readdirSync(section.folder).filter(path=>path.endsWith('.md')).sort()
    assert.deepEqual(section.items.map(c=>c.link.split('/').at(-1)+'.md').sort(),actual)
    for(const c of section.items) assert.ok(text(c).startsWith('# '+c.title+'\n'),c.link)
  }
})

test('each lesson illustrates its topic and links to the next lesson',()=>{
  for (const [i,c] of chapters.entries()){
    const article=text(c)
    assert.match(article,/^<(?:BasicFigure|CoreFigure|AppFigure|EngineeringFigure|ProtocolFigure|Lab|DeliveryLab|ObservationLab|RecoveryTrace)\b/m,c.link)
    const next=chapters[i+1]
    if(!next) continue
    const path=next.folder===c.folder ? './'+next.link.split('/').at(-1) : '..'+next.link
    assert.ok(article.includes(']('+path+')') || article.includes(']('+path+'#'), c.link+' → '+path)
  }
})

test('fixed source links and quoted Go lines match the teaching commit',t=>{
  let files
  try {
    files=new Set(execFileSync('git',['ls-tree','--full-tree','-r','--name-only',revision],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim().split('\n'))
  } catch {
    if (process.env.GITHUB_ACTIONS === 'true') throw Error('Missing teaching commit '+revision)
    t.skip('Requires the LQUIC repository with full history')
    return
  }
  const source=execFileSync('git',['show',revision+':internal/packetprotection/initial_vectors_test.go'],{encoding:'utf8'})
  const vectors=JSON.parse(readFileSync('.vitepress/theme/vectors.json','utf8'))
  for (const [key,rfc] of [['v1',9001],['v2',9369]]) {
    const sample=source.split('const rfc'+rfc+'ClientPacket = `')[1].split('`')[0]
    assert.equal(sample.replace(/\s/g,''),vectors[key])
  }
  const cache = new Map()
  for(const c of chapters) {
    const article=text(c)
    assert.ok(!article.includes("@[go]("), c.link+" has unexpanded Go excerpts")
    for(const [,sha,file] of article.matchAll(/github\.com\/luzhuzai\/LQUIC\/blob\/([0-9a-f]{40})\/([^)#]+)/g)){
      assert.equal(sha,revision)
      assert.ok(files.has(file),c.link+' '+file)
    }
    const quotes = [...article.matchAll(/^\[([^\s]+\.go) · L(\d+)–(\d+)\]\((.+)\)\n\n~~~go\n([\s\S]*?)\n~~~/gm)]
    assert.ok(quotes.length > 0, c.link+' should demonstrate LQUIC code')
    assert.equal(quotes.length, (article.match(/\.go · L\d+–\d+/g) ?? []).length, c.link+' malformed quote')
    for(const [,file,start,end,link,body] of quotes){
      assert.equal(link, 'https://github.com/luzhuzai/LQUIC/blob/'+revision+'/'+file+'#L'+start+'-L'+end, c.link)
      if(!cache.has(file)) cache.set(file,execFileSync('git',['show',revision+':'+file],{encoding:'utf8'}).split('\n'))
      const lines=cache.get(file).slice(+start-1,+end)
      assert.equal(lines.length, +end - +start + 1, c.link+' '+file)
      const indent=Math.min(...lines.filter(line=>line.trim()).map(line=>line.match(/^\s*/)[0].length))
      assert.equal(body,lines.map(line=>line.slice(indent)).join('\n'),c.link+' '+file)
    }
  }
})
