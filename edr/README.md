# Rustinel 开源端点检测文档：翻译与总结索引

> 整理日期：2026-11-13
> 材料来源：https://rustinel.io/ 官网与博客（页脚版本 **v1.9.1**，Apache 2.0）
> 说明：下文数字、钩子和缺口都来自这些页面自己的表述，不是对源码或现网传感器的复测。页面之间有口径冲突，见文末。

## 去重

用户给出 15 个链接，去掉重复后是 11 篇：

| 保留 | 去掉的重复 |
|------|------------|
| [平台遥测](https://rustinel.io/platforms/) | 同一 URL 出现 2 次 |
| [规则库](https://rustinel.io/rules/) | 同一 URL 出现 2 次 |
| [静默失效](https://rustinel.io/blog/silent-detection-failures/) | 同一 URL 出现 2 次 |
| [Capture / Replay](https://rustinel.io/blog/replay-sigma-rules-recorded-telemetry/) | 同一 URL 出现 2 次 |

## 归类与阅读顺序

| 类 | 文档 | 这篇解决什么问题 |
|----|------|------------------|
| 定位 | [开源 EDR 是什么](rustinel-introducing-开源EDR定位-翻译与总结-20261113.md) | 它自称什么、不做什么、三平台遥测差在哪、SigmaHQ 能命中多少 |
| 定位 | [工作方式（首页）](rustinel-how-it-works-首页流水线-翻译与总结-20261113.md) | 三种用法、Collect → Normalize → Detect → Alert、Capture/Replay 闭环 |
| 遥测 | [平台与 logsource](rustinel-platforms-telemetry-翻译与总结-20261113.md) | Windows / Linux / macOS 各采什么，Sigma logsource 矩阵 |
| 遥测 | [Linux EDR](rustinel-linux-edr-翻译与总结-20261113.md) | Linux 侧工具对照、eBPF 钩子、2026-10 写明的缺口 |
| 遥测 | [Windows EDR](rustinel-windows-edr-翻译与总结-20261113.md) | ETW 与事件日志、审计策略陷阱、ETW 够不到的注入类遥测 |
| 遥测 | [eBPF 实践说明](rustinel-ebpf-linux-endpoint-detection-翻译与总结-20261113.md) | 内核程序与用户态分工、和 auditd 的关系、argv/路径截断 |
| 检测工程 | [Sigma 与 YARA](rustinel-sigma-vs-yara-翻译与总结-20261113.md) | 行为检测和内容检测怎么叠，YARA 实际扫什么 |
| 检测工程 | [SigmaHQ 覆盖率测量](rustinel-sigma-coverage-measured-翻译与总结-20261113.md) | 「能开火」不是「能检出」，以及什么字段挡住了其余规则 |
| 检测工程 | [检测如何静默失效](rustinel-silent-detection-failures-翻译与总结-20261113.md) | 九类不出错、也不告警的失效 |
| 检测工程 | [对录制回放规则](rustinel-capture-replay-翻译与总结-20261113.md) | 录一次行为、离线回放同一检测器 |
| 规则库 | [官方 120 条全文](rules/README.md) | 目录页原文、中文说明、使用场景，以及规则仓库 `7ab0082` 的 Sigma/YARA 全文 |
| 规则库 | [120 条归纳](rustinel-detection-rules-library-翻译与总结-20261113.md) | 传感器语义和与博客的口径差异，不是逐条全文 |

架构图：[rustinel-detection-pipeline.drawio](rustinel-detection-pipeline.drawio)

## 一句话定位

Rustinel 把自己定义成**端点检测运行时**，而不是商业 EDR 平台：Windows 用 ETW + 事件日志，Linux 用 eBPF（Aya，内核 5.8+ 且要有 BTF），macOS 用 Endpoint Security + `/dev/bpf`（实验性）。事件先归一成跨平台、偏 Sysmon 字段的模型，再在端点本地跑 Sigma、YARA 和 IOC，默认把 ECS NDJSON 写在本机。没有必需的云控制面。它明确不做：SaaS 舰队控制台、托管检测与响应、内核级防篡改、对高权限攻击者的预防保证、内核驱动。

可选的进程终止是「告警之后再杀」，默认关闭，带 dry-run。进程可能已经完成动作。

## 主流水线

```mermaid
flowchart LR
  subgraph collect [采集]
    ETW["Windows: ETW + System/Security 事件日志"]
    EBPF["Linux: eBPF / Aya<br/>sched tracepoint, connect, openat/unlinkat/renameat"]
    ESF["macOS: Endpoint Security + /dev/bpf"]
  end
  NORM["归一化<br/>Sysmon 风格字段, ECS 对齐"]
  subgraph detect [端点本地检测]
    SIGMA["Sigma 无状态匹配<br/>之后做关联"]
    YARA["YARA 文件扫描<br/>内存扫描默认关"]
    IOC["IOC: 哈希异步<br/>IP/域名/路径内联"]
  end
  ALERT["ECS NDJSON<br/>默认本地"]
  CAP["capture: 归一化事件 + manifest"]
  REPLAY["replay: 同一检测服务<br/>跳过 YARA 和哈希 IOC"]

  ETW --> NORM
  EBPF --> NORM
  ESF --> NORM
  NORM --> SIGMA
  NORM --> YARA
  NORM --> IOC
  SIGMA --> ALERT
  YARA --> ALERT
  IOC --> ALERT
  NORM --> CAP
  CAP --> REPLAY
  REPLAY --> SIGMA
  REPLAY --> IOC
```

Linux 侧更细的数据路径、Windows 侧 ETW 与审计策略的分叉，分别在对应专文里。

## 三平台各自真正多出来的东西

- **Windows 最宽**：注册表、镜像加载、PowerShell 脚本体、WMI、服务、计划任务，以及 ETW 不携带的 Security 通道。Security 通道订到了不等于有事件，主机审计策略不改的话，默认基本只有 4624。
- **Linux 是钩子清单**：进程起停、`connect`、`openat` / `unlinkat` / `renameat`、UDP 53 明文 DNS。2026-10 的 Linux 专文写明没有入站 `accept`、没有源地址端口、没有库加载 / 模块加载 / ptrace 事件。规则库正文又写 1.6.0 起用 fexit 上报 accepted connection。这两处冲突，不能当成已核实事实，见下文。
- **macOS 实验性**：进程和文件走 Endpoint Security；网络和 DNS 走抓包，进程归因是尽力而为。需要 root 和一次完全磁盘访问授权。

同一条 Sigma 只有在「这个平台采集了它的 logsource，且它引用的字段都被填上」时才会命中。Windows 规则不会自动变成 Linux 检测。

## SigmaHQ 测量（厂商自己的数，2026-08-19）

语料 SigmaHQ `da9bb07`，3783 条；引擎提交 `4d391a6`。「能开火」= 规则引用的字段都有真实传感器填充，不等于能抓住对手。

| 平台 | 规则数 | 能开火 | 没有采集器 | 字段永远为空 |
|------|--------|--------|------------|--------------|
| Windows | 2875 | 2138（74.4%） | 448（15.6%） | 289（10.1%） |
| Linux | 248 | 177（71.4%） | 65（26.2%） | 6（2.4%） |
| macOS | 75 | 74（98.7%） | 0 | 1（1.3%） |

其余 585 条是云、网络设备和 SaaS 日志，端点传感器不声称覆盖。Linux 被挡住的 65 条里有 54 条是 auditd 规则（`type`、`a0`–`a4`、`exe`、`syscall`），多挂 eBPF 钩子解不开。模块加载、ptrace、`accept()`、TCP DNS 对这份公开语料的解锁数是 0。

作者后来写明：这次 Windows 数字是下限。`Provider_Name`、`ImagePath`、`IntegrityLevel`、`Initiated`、`User`、延迟计算的 `Hashes` / `Imphash`、PowerShell 4103、Security 通道采集器都是这次测量之后补上的。当前文档另有一个更粗的指标——「能对上活跃采集器而加载」：Windows 2709、Linux 178、macOS 86。两个指标不能相减。

## 规则库规模（页面标注，不是 SigmaHQ）

官方策展库：**120 条检测，71 个 ATT&CK 技术，8 个 pack，3 个平台**。拆开是 Windows 64、Linux 31、macOS 25；其中 YARA 9 条，其余为 Sigma。首页给的默认包是 Linux Essential 10 条检测 / 11 个技术、Windows Essential 19 条检测 / 18 个技术。规则页没有公布 pack 成员名单，不能把 120 条都当成低噪声默认包。

同一事件多条规则命中时，只报最高严重级别；关联告警另外加。所以低级别规则可以一直在匹配、告警流里却是 0。关联状态在规则热加载时清空。

## 文档之间没有对齐的地方

这些冲突都写在官网自己的页面上。没有源码或 limitations 原文之前，下面几条不能判哪边是 v1.9.1 的实现。

1. **Linux 有没有入站连接。** 2026-10 的 [Linux 专文](https://rustinel.io/blog/open-source-edr-for-linux/)和介绍文写：只有出站 `connect()`，没有 `accept()`，每条网络事件都是 `Initiated: true`，入站是缺失而不是报错。规则库里「Outbound Network Connection from Shell Binary」写：1.6.0 起 **fexit 层会上报 accepted connection**，所以规则要求 `Initiated=true` 把它们排除掉。平台页（2026-09）只列了 `sys_enter_connect`，没提 fexit。
2. **macOS 自带 bash 有没有 `/dev/tcp`。** 「macOS Reverse Shell via /dev/tcp」写 Apple 的 `/bin/bash`（以及作为同一二进制的 `/bin/sh`）支持 `/dev/tcp`。「Outbound Network Connection from Shell Binary (macOS)」写 Apple 自带 `/bin/bash` **没有** `/dev/tcp`，常见触发是 Homebrew 或攻击者拷来的 bash。
3. **`User` 是 real UID 还是 effective UID。** 2026-10 的局限性文章给出测量：setuid-root 时用户态 `euid=0`，传感器 `User=1000`。规则库「Shell Running as Root Through a SUID Binary」要求 effective UID 为 0 且 real UID 不是 root，并写明依赖 **v1.6.0 起填充的凭据字段**。两句话可以同时成立（`User` 仍是 ruid，另有凭据字段），但规则页没有给出这些字段的名字。
4. **告警 JSON 形状。** 首页示例是嵌套对象（`rule.name` 写成 `rule: { name }`）。博客示例是扁平 ECS 点分字段，并带 `ecs.version: 9.4.0`。录制文件又是第三种结构：`fields.Image` / `fields.CommandLine`，发生在检测之前。
5. **eBPF 专文自相矛盾。** 能力列表写「出站和入站 TCP/UDP」，同文局限性改口为只有出站 `connect()`。以局限性小节和 2026-10 Linux 专文为准来读「作者后来承认的缺口」；不要把能力列表里的 inbound 当成已证实能力。
6. **覆盖率有两个分母。** 2026-08-19 的「能开火」和后来的「对上采集器就加载」不是同一个数。macOS 98.7% 建立在 75 条很薄的语料上，作者自己提醒不要读成「macOS 支持最强」。

## 这些页面没有给出的东西

没有 CPU / 内存开销百分比，没有和 Falco、Tetragon 的对照实验，没有钩子源码，没有 BTF/CO-RE 的加载失败矩阵。ETW 缓冲、Windows 启动后文件归因、命令行回填成功率、YARA 队列长度这些有测量，分别记在 Windows 专文、静默失效和 Sigma/YARA 文里。
