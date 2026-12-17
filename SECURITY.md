# LQUIC Security Policy

**English** · [简体中文](#报告安全问题)

## Reporting a vulnerability

**Email [luzhuzai@gmail.com](mailto:luzhuzai@gmail.com) privately** with a subject starting with `[LQUIC Security]`. Please keep vulnerability details, reproductions and patches out of public issues, pull requests and discussions.

This policy covers the QUIC transport, HTTP/3, experimental extensions and examples. If you are unsure whether a bug affects security, use email first. For ordinary bugs and feature requests, use [GitHub Issues](https://github.com/luzhuzai/LQUIC/issues).

### What to include

- **Version and environment** — Include the full commit ID (`git rev-parse HEAD`), Go version (`go version`), OS and architecture. If you have already tested the current `main` branch, include the result.
- **Impact** — Identify the affected client or server, protocol version, relevant settings, prerequisites and possible consequences.
- **Reproduction** — Provide a minimal local test, expected and observed behavior, and sanitized logs. Only test systems you are authorized to use.

Remove private keys, TLS key logs, session tickets, tokens, cookies and personal data. If sensitive material is essential to reproduce the issue, arrange a secure transfer with the maintainer before sending it.

### Coordinated disclosure

Use the same email thread to confirm the impact, verify a fix and agree on a disclosure date. Say how you would like to be credited or if you prefer anonymity. See [GitHub Security Advisories](https://github.com/luzhuzai/LQUIC/security/advisories) for published advisories.

---

## 报告安全问题

[English](#reporting-a-vulnerability) · **简体中文**

**请将疑似漏洞私下发送至 [luzhuzai@gmail.com](mailto:luzhuzai@gmail.com)**，邮件主题以 `[LQUIC Security]` 开头。请勿在公开的 Issue、Pull Request 或讨论中发布漏洞细节、复现数据或补丁。

本策略覆盖 QUIC 传输层、HTTP/3、实验性扩展和示例。若不确定问题是否涉及安全，请先通过邮件联系。普通缺陷和功能建议可提交至 [GitHub Issues](https://github.com/luzhuzai/LQUIC/issues)。

### 报告内容

- **版本和环境**　请提供完整提交 ID（`git rev-parse HEAD`）、Go 版本（`go version`）、操作系统和架构。若已在当前 `main` 分支验证，请附上结果。
- **影响范围**　请说明受影响的客户端或服务端、协议版本、相关配置、触发条件和潜在后果。
- **复现方式**　请提供最小本地测试、预期与实际行为及脱敏后的日志。请仅在获授权的系统上测试。

请移除私钥、TLS 密钥日志、会话票据、令牌、Cookie 和个人数据。如果复现确实需要敏感材料，请先与维护者约定安全的传输方式。

### 协调披露

请在同一邮件线程中与维护者核实影响、验证修复并商定公开日期。如希望在公告中署名或保持匿名，请在报告中说明。已公开的安全公告可在 [GitHub Security Advisories](https://github.com/luzhuzai/LQUIC/security/advisories) 查看。
