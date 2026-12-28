<script setup>
import { useData } from 'vitepress'
const { theme } = useData()
</script>

# 学习社区

欢迎带着具体的协议问题、实验结果或勘误参加讨论。课程无需登录即可阅读。学习进度保存在当前浏览器，清除网站数据会清空记录。

## 讨论与提问

<div v-if="theme.discussions">

前往 [GitHub Discussions](https://github.com/luzhuzai/LQUIC/discussions) 交流协议原理或分享实验。使用 GitHub 账号发言，请先搜索是否已有相同问题。

</div>
<p v-if="theme.giscus">每章底部的 Giscus 评论与 GitHub Discussions 互通。首次站内评论需要授权，也可以直接在 GitHub 回复。</p>
<p v-if="!theme.discussions">GitHub Discussions 尚未启用。现阶段请通过 <a href="https://github.com/luzhuzai/LQUIC/issues">GitHub Issues</a> 提问、分享实验结果或报告文档错误。</p>

一个方便大家复现的问题可以这样写：

```text
标题：[第 3 章] 最大确认包号是 5，为什么包 3 还没有判丢？
依据：RFC 9002 `6.1.1
我的推演：5 − 3 = 2，还没有达到包阈值。
疑问：如果经过了 95 ms，时间阈值如何参与判断？
```

如果是普通软件缺陷，请在 [Issues](https://github.com/luzhuzai/LQUIC/issues) 附上提交号、Go 版本、系统、最小复现命令和实际输出。公开日志前移除令牌、私钥、会话票据和个人信息。

::: warning 安全问题请私下报告
发现疑似安全漏洞时，请遵循 [SECURITY.md](https://github.com/luzhuzai/LQUIC/blob/main/SECURITY.md) 的私密报告流程，避免在评论、Issue 或 PR 中公开细节。
:::

## 参与教程共建

1. 在已发布站点点击“在 GitHub 上编辑此页”，或者在自己的分支修改 `website/` 下的 Markdown。
2. 解释协议时附 RFC 章节，解释 LQUIC 时附源码版本和测试。请标明哪些结论只适用于某个示例或实现。
3. 在 `website/` 目录运行 `npm ci` 与 `npm run build`，确认构建通过后提交 Pull Request。

讨论时欢迎指出推理中缺少的条件，也请给出可以复核的依据。遇到不同的实验结果，先核对环境和版本。
