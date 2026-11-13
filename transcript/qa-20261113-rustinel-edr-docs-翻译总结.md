# Rustinel 官网文档翻译总结 — 技术对话记录

> 日期：2026-11-13
> 会话主题：将 rustinel.io 的产品页、平台页、规则库和多篇博客去重后翻译总结，归入 `edr/`
> 参与方：用户 + Cursor Agent

## 会话概要

用户给出 15 个 rustinel.io 链接（含重复），要求翻译、总结、去重，并自动归类到 `edr` 目录。材料是厂商公开文档，页脚版本 v1.9.1、Apache 2.0。本次没有阅读 Rustinel 源码，所有钩子、数字和缺口都标注为页面自述。多篇文档对 Linux 入站连接、macOS 自带 bash 的 `/dev/tcp`、以及 Sigma `User` 与凭据字段的说法不一致，已在索引中单列，没有择一当成事实。

## 去重结果

15 个链接收成 11 篇：

- `platforms/`、`rules/`、`silent-detection-failures`、`replay-sigma-rules-recorded-telemetry` 各出现两次，只保留一篇。
- 规则库正文来自本次上传的页面抓取，120 条标题用脚本从粘连文本里拆出，与页面标注的 120 一致（Windows 64、Linux 31、macOS 25）。

## 落盘

| 路径 | 内容 |
|------|------|
| `edr/README.md` | 索引、去重、阅读顺序、主流水线、口径冲突 |
| `edr/rustinel-detection-pipeline.drawio` | 采集 → 归一化 → Sigma/YARA/IOC → 告警，以及 capture/replay |
| `edr/rustinel-introducing-开源EDR定位-翻译与总结-20261113.md` | 产品定义、三平台差异、SigmaHQ 头条数字、它不是什么 |
| `edr/rustinel-how-it-works-首页流水线-翻译与总结-20261113.md` | 三种用法、四步流水线、Essential 包规模 |
| `edr/rustinel-platforms-telemetry-翻译与总结-20261113.md` | 传感器清单与 Sigma logsource 矩阵 |
| `edr/rustinel-linux-edr-翻译与总结-20261113.md` | 与 Falco/Tetragon/auditd 的定位对照、Linux 缺口 |
| `edr/rustinel-windows-edr-翻译与总结-20261113.md` | ETW 与 Security 通道、注入类遥测缺失 |
| `edr/rustinel-ebpf-linux-endpoint-detection-翻译与总结-20261113.md` | 内核/用户态分工、argv 与路径上限、auditd 字段模型 |
| `edr/rustinel-sigma-vs-yara-翻译与总结-20261113.md` | 两层分工、YARA 队列与跳过条件 |
| `edr/rustinel-sigma-coverage-measured-翻译与总结-20261113.md` | 2026-08-19 测量与随后被补上的字段 |
| `edr/rustinel-silent-detection-failures-翻译与总结-20261113.md` | 九类静默失效 |
| `edr/rustinel-capture-replay-翻译与总结-20261113.md` | 录制、清单、回放边界 |
| `edr/rustinel-detection-rules-library-翻译与总结-20261113.md` | 120 条目录，以及规则正文里的传感器语义 |

## 用户问题

翻译并总结下列文档，去重后归入 edr 目录：

- https://rustinel.io/blog/open-source-edr-for-linux/
- https://rustinel.io/#how-it-works
- https://rustinel.io/platforms/
- https://rustinel.io/blog/open-source-edr-for-windows/
- https://rustinel.io/blog/open-source-edr-for-windows-and-linux/
- https://rustinel.io/blog/silent-detection-failures/
- https://rustinel.io/rules/
- https://rustinel.io/blog/sigma-rules-vs-yara/
- https://rustinel.io/blog/replay-sigma-rules-recorded-telemetry/
- https://rustinel.io/blog/sigma-rule-coverage-measured/
- https://rustinel.io/blog/ebpf-linux-endpoint-detection/

## 结论

Rustinel 在这些页面里把自己定义成端点检测运行时：Windows ETW + 事件日志、Linux eBPF（Aya，5.8+ 且要 BTF）、macOS Endpoint Security + `/dev/bpf`（实验）。检测在端点本地完成（Sigma、YARA、IOC），告警默认是本地 ECS NDJSON。公开测量（SigmaHQ `da9bb07`，2026-08-19）里 Linux 248 条有 177 条能开火，被挡住的主要是 auditd 字段而不是缺少钩子。规则库另有 120 条自有检测，不能和 SigmaHQ 百分比混用。

未核实、因而没有下结论的三点：Linux 是否从 1.6.0 起用 fexit 上报 accepted connection；Apple 自带 bash 是否支持 `/dev/tcp`；Sigma `User` 之外的凭据字段具体叫什么。
