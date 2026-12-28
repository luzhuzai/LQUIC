# LQUIC Learn 维护说明

站点使用 VitePress，默认路径为 `/LQUIC/`。本说明不参与站点构建。七部分课程分别位于 `basics/`、`core/`、`source/`、`http3/`、`experiments/`、`performance/`、`frontier/`。首页、实验与社区分别由 `index.md`、`labs.md`、`community.md` 提供。

## 本地开发

使用 Node.js 24 和 npm。在仓库根目录执行以下命令。

```sh
cd website
npm ci
npm run dev
```

按终端给出的地址访问，路径保留末尾的 `/LQUIC/`。修改 Markdown 时页面自动刷新。按 Ctrl+C 停止。

验证正式构建并在本机预览：

```sh
npm test
npm run build
npm run preview
```

默认预览地址为 [http://127.0.0.1:4173/LQUIC/](http://127.0.0.1:4173/LQUIC/)。产物位于 `.vitepress/dist/`。不要直接双击 HTML，静态资源需要从站点基路径加载。依赖、缓存和生成的页面已忽略。VitePress 1.6.4 默认解析到的 Vite 5 依赖树存在审计告警，项目通过 npm overrides 统一使用 Vite 7 和对应的 Vue 插件。升级后请复测构建、搜索和主题切换。

运行仓库的性能基准时，请另用一份干净的 Git 工作树。站点构建会将教学用的 Go 文件复制到忽略目录，若在同一工作树中运行，基准脚本计算的源码摘要可能与 Git 归档不同。

## 编写和复现源码课

在 Markdown 的独立一行写入 `@[go](internal/transport/ack.go:76-85)`，前后各留一行空白。在 `website` 运行 `npm run excerpts`，脚本从固定教学提交读取原文，生成永久链接和 Go 代码块。VitePress 从链接解析原始行号。修改引用时用新标记替换原链接与代码块，再运行 `npm test`。行号、文件路径、链接和引文都必须匹配。

`npm run trace` 需要本地包含教学提交的 Git 仓库、tar 和快照声明的 Go 工具链。它会在临时目录解包快照，将 `public/testdata/trace_test.go` 放入内部传输包，实际运行三个虚拟时钟用例，并与 `.vitepress/theme/trace.json` 比较。更新教学用例后可用 `npm run trace -- --write` 生成新记录，复核图中文字、数值和断言。网页只回放记录，浏览器无需 Go。

## 图解与连续阅读

文章标题、首页条目和侧栏共用同一份课表。新课应在开头交代问题与已有知识的联系，末尾用具体问题链接下一篇。调整顺序时，同时检查前后篇与跨部分的连接。运行 `npm test` 核对标题、步骤入口、下一篇链接和固定源码引用。

可播放图解使用 `FigurePlayer.vue`，每一步提供标题、解释和从零开始的 `step`。图形根据步骤更新，读者可点击进度条跳转。`BasicFigure` 和 `CoreFigure` 对应原理，`EngineeringFigure` 对应源码和性能，`AppFigure` 对应 HTTP/3 和扩展，实验使用 `Lab` 与 `ObservationLab`。在浏览器检查窄屏与深色模式，动效停用时仍应能理解每一步。

## 编写与验证课程

- `.vitepress/course.ts` 提供章节顺序、标题、摘要和稳定 ID。每章对应 `<folder>/<id>.md`，首页、侧边栏和上下篇由目录生成。修改标题时保留 ID，学习进度和 Giscus 讨论都依赖它。
- 调整源码版本时，同时更新教程中的 GitHub 固定链接和第一章的检出命令。实验在独立的练习目录里运行，参考[实验清单](./labs.md)和各章命令。核对每个测试名的 RUN 和 PASS 行。
- 构建时 VitePress 会检查页面链接。手工验收时，搜索“队头阻塞”，切换模拟丢包位置，点击补齐，标记学完并刷新首页，确认进度和继续学习按钮正确。在移动设备上检查目录和表格。
- `.vitepress/theme/LessonEnd.vue` 管理章节讨论。`.vitepress/theme/DeliveryLab.vue` 仅演示按序交付，不建立网络连接。阅读进度只保存在当前浏览器。

## 如何维护实验与引用

- 本版以 `f22c3da2f6179b71d7d61dfa765c130b24fd5639` 为教学提交。网页中的性能记录只适用于各自声明的环境。前沿协议版本核对日期写在 [进展表](./frontier/status.md) 中。更新标准版本时单独说明已验证的实现范围。
- 使用 Node.js 24 执行 `npm test`，检查课程覆盖、讨论标识、源码引用、实验边界与离线样本。Git 检查需要本地历史包含教学提交，浅克隆缺少该提交时本地会标记跳过。Pages 构建获取完整历史并要求检查通过。
- `.vitepress/theme/models.mjs` 提供教学计算，`Lab.vue` 和 `ProtocolFigure.vue` 负责互动和时序演示。离散模型与真实协议栈的区别需保留在课程正文中。
- `vectors.json` 的两个客户端示例来自教学提交 `internal/packetprotection/initial_vectors_test.go` 的 rfc9001ClientPacket 和 rfc9369ClientPacket。离线样本 `public/initial-vectors.pcap` 使用这两份 UDP 载荷及合成网络头，不含用户流量。

## 准备公开发布

以下步骤供决定上线时使用。仅本地开发无需启用 GitHub 服务。

1. 在仓库 Settings → General → Features 启用 Discussions。可以建立问答分类供自由提问，另建公告类型的“文章评论”分类供 Giscus 使用。
2. 给 [Giscus GitHub App](https://github.com/apps/giscus) 授予本仓库访问权。在 [Giscus 配置页](https://giscus.app/zh-CN) 输入 `luzhuzai/LQUIC` 并选定文章评论分类，读取生成代码中的 `data-repo-id` 和 `data-category-id`。
3. 在 Settings → Secrets and variables → Actions → Variables 建立下面两个仓库变量。使用公开 ID，切勿把 GitHub 令牌或其他私密信息放进前端配置。
4. 在 Settings → Pages 的 Build and deployment 中选择 GitHub Actions。第一次上线时将 `website/` 和 `.github/workflows/pages.yml` 一起合入 `main`。若只变更仓库设置或变量，在 Actions → LQUIC Learn 对 `main` 手动运行一次。
5. 部署成功后访问 [项目站点](https://luzhuzai.github.io/LQUIC/)，确认静态资源、章节深链接、搜索和评论均正常。编辑按钮只在 GitHub Actions 构建时显示，指向 `main/website/`，需待网站文件合入后才能使用。

| 变量名 | 对应值 |
| --- | --- |
| `GISCUS_REPO_ID` | `data-repo-id` |
| `GISCUS_CATEGORY_ID` | `data-category-id` |

两项都为空时不加载评论组件，工作流根据仓库事件中的 `has_discussions` 选择 Discussions 或 Issues 入口。本地可设 `DISCUSSIONS_ENABLED=true` 预览仅启用论坛的状态。只提供其中一个 ID 会导致构建失败。两项齐全时按 `lquic-<folder>-<id>` 严格匹配主题，切换章节会切换讨论，评论需要 GitHub 账号授权。

[发布工作流](../.github/workflows/pages.yml) 对涉及站点的 PR 及推送至 `v1.0.0-learn` 的站点变更执行测试和构建。仅 `main` 的网站变更或在 `main` 手动运行时才会上传静态产物并部署。构建任务只有内容读取权限，发布任务另外使用 Pages 和 OIDC 权限。原有 Go 测试工作流与此配置相互独立。

参考 [VitePress 部署指南](https://vitepress.dev/guide/deploy) 和 [GitHub Pages 自定义工作流](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages)。
