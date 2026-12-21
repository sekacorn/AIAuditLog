# AIAuditLog

<p align="center">
  <a href="README.md">English</a> ·
  <strong>简体中文</strong> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.pt-BR.md">Português (Brasil)</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.de.md">Deutsch</a> ·
  <a href="README.ar.md">العربية</a>
</p>

**面向 AI 模型、智能体、工具和策略的可移植、注重隐私、防篡改的审计证据。**

> 本文是英文 [README](README.md) 的翻译摘要，内容以英文版为准。最后同步：2026-12-21。欢迎母语使用者改进译文。

Beta 版 · Apache-2.0 · Python 3.11–3.13 · 最新版本：[![aiauditlog](https://img.shields.io/pypi/v/aiauditlog.svg?label=aiauditlog)](https://pypi.org/project/aiauditlog/)

## 概述

AIAuditLog 以与供应商无关的格式记录 AI 系统做了什么、为什么这样做、涉及哪些模型和策略、访问了哪些数据和工具，以及结果如何。证据本地优先、只追加、确定性，适合在 CI 中审查。包名为 `aiauditlog`，命令为 `aiaudit`，Python 导入名为 `ai_audit_log`。

本项目是 [Linux of AI](https://github.com/sekacorn/Linux-of-Ai) 生态的一部分，可独立使用。Linux of AI 是独立的开源项目，与 Linux 基金会没有任何隶属、认可或赞助关系。

## 功能

- 带版本的 JSON 事件信封与 JSON Schema 导出；AI、智能体、工具、策略、本体和基准上下文的类型化模型
- 基于 RFC 8785 的规范化 JSON、SHA-256 事件摘要，以及用于防篡改的可选哈希链
- 检查点、可选的 Ed25519 检查点签名与签名策略
- JSONL 存储与 SQLite 索引；流轮转、压缩导出与 schema 迁移辅助
- 隐私模式（默认 `minimal`）、确定性脱敏、密钥字段过滤和防公式注入的 CSV 导出
- 事件 schema 1.1 中可选的 `evidence_source`（属于声明，attested），以及离线的 OTLP/JSON 文件导出（`aiaudit export-otlp`）

## 安装

```bash
python -m pip install aiauditlog
aiaudit --version
```

## 快速开始

```bash
aiaudit validate examples/basic/event.json
aiaudit append build/audit.jsonl --event examples/basic/event.json
aiaudit verify build/audit.jsonl
aiaudit summarize build/audit.jsonl
```

## 局限与边界

- 哈希链是防篡改的（tamper-evident），不是不可变的；能重写整个日志的攻击者可以重新计算未签名的链。
- 签名的可信度取决于密钥保管；本工具不能证明现实世界中的操作者身份。
- SQLite 索引不是防篡改的；时间戳依赖系统时钟。
- 脱敏和密钥检测基于键名和模式，并不完美。
- 审计记录不执行策略，也不保证模型正确；合规映射仅供参考，不构成法律意见。
- 1.0 之前 schema 可能变化。

## 安全

尚未发布任何安全公告。

报告漏洞：请在 Security 标签页使用 **Report a vulnerability**（GitHub 私密漏洞报告），不要提交公开 issue。详见 [SECURITY.md](SECURITY.md)。

## 完整文档（英文）

命令、配置、API 和全部局限说明请见英文 [README](README.md)。

## 许可证

本项目采用 [Apache License 2.0](LICENSE)。
