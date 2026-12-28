// Run the lesson against an isolated copy, including the upstream test helpers.
import { execFileSync } from 'node:child_process'
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'

const revision = 'f22c3da2f6179b71d7d61dfa765c130b24fd5639'
const output = '.vitepress/theme/trace.json'
const dir = mkdtempSync(join(tmpdir(), 'lquic-trace-'))
try {
  const archive = join(dir, 'source.tar')
  const repo = execFileSync('git', ['rev-parse', '--show-toplevel'], { encoding: 'utf8' }).trim()
  execFileSync('git', ['archive', '--output=' + archive, revision], { cwd: repo })
  execFileSync('tar', ['-xf', archive, '-C', dir])
  copyFileSync('public/testdata/trace_test.go', join(dir, 'internal/transport/learn_trace_test.go'))
  const log = execFileSync('go', ['test', '-count=1', '-v', '-run', '^TestLessonTrace$', './internal/transport'], { cwd: dir, encoding: 'utf8' })
  const traces = Object.fromEntries([...log.matchAll(/^TRACE (\w+) (.+)$/gm)].map(([, k, data]) => [k, JSON.parse(data)]))
  assert.deepEqual(Object.keys(traces), ['threshold', 'timer', 'reorder'])
  for (const [name, rows] of Object.entries(traces)) {
    console.log(name)
    console.table(rows)
  }
  if (process.argv.includes('--write')) writeFileSync(output, JSON.stringify(traces, null, 2) + '\n')
  else assert.deepEqual(traces, JSON.parse(readFileSync(output, 'utf8')))
} catch (error) {
  if (error.stdout) console.error(error.stdout)
  throw error
} finally {
  rmSync(dir, { recursive: true, force: true })
}
