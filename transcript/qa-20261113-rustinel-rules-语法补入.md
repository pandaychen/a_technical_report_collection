# Rustinel 120 条规则补入检测语法

> 日期：2026-11-13
> 参与方：用户 + Cursor Agent

## 用户要求

先推送已有文档更新，再把 120 条规则对应的详细语法补进文档。

## 处理

已有文档提交 `c3d19c4` 已推到 `origin/main`（`a3abe91..c3d19c4`）。语法是这次新补的内容，还没有再次提交。

语法不从目录页改写。浅克隆 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) 当时的 `main`，提交 `7ab0082`（2026-11-10）。Sigma 按 `title:` 与目录标题精确对齐；YARA 同名规则（Msfvenom、Sliver、XMRig）按平台目录分开。120 条全部对上：Linux 31、macOS 25、Windows 64。每条在「使用场景」后增加「检测语法」，内容是对应 `.yml` / `.yar` 全文。

该提交比网站目录多 14 条 Sigma，没有写进这 120 条文档。名单在 `edr/rules/README.md`。

## 落盘

- `edr/rules/linux.md`
- `edr/rules/macos.md`
- `edr/rules/windows.md`
- `edr/rules/README.md`
- `edr/README.md`
- `edr/rustinel-detection-rules-library-翻译与总结-20261113.md`（只加了语法所在位置的指向）
