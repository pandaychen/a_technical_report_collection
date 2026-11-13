# Rustinel 规则库 120 条全文落盘

> 日期：2026-11-13
> 来源：https://rustinel.io/rules/
> 参与方：用户 + Cursor Agent

## 用户要求

针对规则库页面，把 120 条规则、说明和使用场景全部存成 Markdown，并按 Linux、macOS、Windows 分类。要求包含页面内容。

## 处理

目录页没有独立的「使用场景」字段，说明就是每条卡片上的那段话。每条保存三块：页面原文、中文说明、从原文整理出的使用场景（命中条件、攻击情形、前置条件、原文写明的缺口）。没有把详情页上的 Sigma/YARA YAML 补进来，因为那不在这个目录页上。

页面转 Markdown 时丢了三处说明（Defender PowerShell、命令行清日志、WMI 订阅），已用同一次页面抓取里的原文补回。四处尖括号占位（`/proc/<pid>`、`/Users/<name>`、两处 `<user>`）被当成标签吃掉，已按原始文本补回。

## 落盘

- `edr/rules/linux.md`：31 条
- `edr/rules/macos.md`：25 条
- `edr/rules/windows.md`：64 条
- `edr/rules/README.md`：索引
