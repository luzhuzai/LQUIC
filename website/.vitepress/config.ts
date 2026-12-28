import { defineConfig } from 'vitepress'
import { parts, repo } from './course'

const base = '/LQUIC/'
const repoId = process.env.GISCUS_REPO_ID
const categoryId = process.env.GISCUS_CATEGORY_ID
if (Boolean(repoId) !== Boolean(categoryId)) throw Error('请同时配置 GISCUS_REPO_ID 和 GISCUS_CATEGORY_ID')

export default defineConfig({
  title: 'LQUIC',
  description: '从 QUIC 协议基础到 Go 实现，跟着 LQUIC 做可复现的网络实验。',
  lang: 'zh-CN',
  base,
  head: [['link', { rel: 'icon', href: base + 'logo.svg' }]],
  srcExclude: ['README.md'],
  cleanUrls: false,
  markdown: {
    config(md) {
      // Keep line numbers in sync with the adjacent GitHub permalink.
      md.core.ruler.after('inline', 'lquic-source-lines', ({tokens}) => {
        for (let i = 2; i < tokens.length; i++) {
          const block = tokens[i]
          if (block.type !== 'fence' || block.info !== 'go') continue
          const line = tokens[i-2].content.match(/\.go#L(\d+)-L\d+\)$/)?.[1]
          if (line) block.info = 'go:line-numbers=' + line
        }
      })
    }
  },
  themeConfig: {
    logo: '/logo.svg',
    nav: [
      { text: '首页', link: '/', activeMatch: '^/$' },
      { text: '课程目录', items: parts.map(p => ({ text: p.label + ' · ' + p.title, link: p.items[0].link })) },
      { text: '动手实验', link: '/labs' },
      { text: '学习社区', link: '/community' }
    ],
    sidebar: [
      ...parts.map(p => ({ text: p.label + ' · ' + p.title, collapsed: true, items: p.items.map(c => ({ text: c.number + '  ' + c.title, link: c.link })) })),
      { text: '参与学习', items: [{ text: '动手实验', link: '/labs' }, { text: '学习社区', link: '/community' }] }
    ],
    giscus: repoId && categoryId ? {repoId, categoryId} : null,
    discussions: process.env.DISCUSSIONS_ENABLED === 'true' || Boolean(categoryId),
    socialLinks: [{ icon: 'github', link: repo }],
    outline: { label: '本页目录', level: [2, 3] },
    editLink: process.env.GITHUB_ACTIONS === 'true'
      ? { pattern: repo + '/edit/main/website/:path', text: '在 GitHub 上编辑此页' }
      : undefined,
    docFooter: { prev: '上一篇', next: '下一篇' },
    darkModeSwitchLabel: '切换主题', lightModeSwitchTitle: '浅色模式', darkModeSwitchTitle: '深色模式',
    sidebarMenuLabel: '学习目录', returnToTopLabel: '返回顶部', skipToContentLabel: '跳到正文',
    search: {
      provider: 'local',
      options: {
        _render(src, env, md) {
          // Let developers search for Go symbols without indexing generated
          // line numbers, punctuation or the repeated go test instructions.
          const searchable = src
            .replace(/^\*\*核对依据\*\*.*$/gm, '')
            .replace(/ · L\d+–\d+\]\(/g, '](')
            .replace(/^在\[课程快照\].*?用 `-v` 核对实际运行的用例名。$/gm, '')
            .replace(/^~~~go\n([\s\S]*?)\n~~~$/gm, (_, code: string) => {
              const symbols = code.match(/\b[a-zA-Z_]\w{3,}\b/g) ?? []
              return [...new Set(symbols)].join(' ')
            })
          const html = md.render(searchable, env)
          return env.frontmatter?.search === false ? '' : html
        },
        miniSearch: {
          options: {
            tokenize: (text: string) => text.toLowerCase().match(/[a-z0-9]+|[\u3400-\u9fff]/g) || []
          },
          searchOptions: { combineWith: 'AND' }
        },
        translations: {
          button: { buttonText: '搜索课程', buttonAriaLabel: '搜索课程' },
          modal: {
            noResultsText: '没有找到相关内容', resetButtonTitle: '清空', displayDetails: '显示详情',
            footer: { selectText: '选择', navigateText: '切换', closeText: '关闭' }
          }
        }
      }
    },
    footer: { message: 'LQUIC · 开源 QUIC 协议学习站', copyright: 'MIT License' }
  }
})
