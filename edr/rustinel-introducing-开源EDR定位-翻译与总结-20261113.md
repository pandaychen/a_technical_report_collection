# 开源 EDR 定位：Rustinel 介绍文翻译与总结

> 原文：[Open-Source EDR for Windows, Linux and macOS: Introducing Rustinel](https://rustinel.io/blog/open-source-edr-for-windows-and-linux/)
> 原文更新：2026 年 10 月
> 翻译与总结：2026-11-13
> 归类：`edr` / 产品定位
> 页脚版本：v1.9.1，Apache 2.0

## 一、这篇在说什么

这篇是产品定义。作者把 Rustinel 称为**开源端点检测运行时**，刻意不叫成熟的企业 EDR 平台。它在 Windows、Linux、macOS 上用各自的原生机制采遥测，在端点本地评估规则，输出 ECS NDJSON。Windows 和 Linux 标为稳定，macOS 标为实验。没有托管控制台，没有必需的云后端，没有专有格式。

作者认为商业 EDR 通常捆在一起的是：内核 Agent、云管理台、行为模型和托管响应。开源这边给的是可以读、可以改、可以接进自己流水线的组件。代价是集成要自己做。

相对商业产品，这篇强调两件他们有、对方通常不公开的东西：一份公开的 SigmaHQ 语料「能开火」比例，以及把遥测录下来、换规则离线回放。

## 二、三平台遥测为什么不能当成同一件事

端点遥测来自不同的内核子系统，这决定规则在哪能响。

### Windows：ETW 加上事件日志

ETW 是原生内核跟踪框架，可以订阅进程创建、网络连接、文件、注册表、PowerShell、WMI、镜像加载等提供程序。Rustinel **直接读 ETW**，另外订阅 **System 和 Security** 事件日志，用来补 ETW 不携带的审计事件。告警用 `event.provider` 区分 `etw` 和 `windows_event_log`。

Security 通道的覆盖取决于**主机审计策略，Rustinel 从不修改它**。默认只审计登录（4624）。其余事件族要打开对应审计子类；对象访问还要在被监视对象上设 SACL。订阅会成功，也不会报错，所以这是静默缺口。

### Linux：eBPF

eBPF 程序挂在系统调用和内核函数上，用户态看到进程、网络、文件和 DNS。Rustinel 把它归一进和 Windows 相同的事件模型，因此同一条 Sigma / YARA **在原则上**可以跨 ETW、eBPF、Endpoint Security 评估。

网络范围在这篇里写死了：Windows 覆盖入站和出站；**Linux 只有出站 `connect()`，入站连接是缺失，不是报错**；macOS 的归因是尽力而为。DNS 三平台都有查询可见性；Linux 只有 UDP 53，DNS-over-TLS 和 DNS-over-HTTPS 看不见。

### macOS：Endpoint Security 和 `/dev/bpf`

进程和文件走 Endpoint Security，网络和 DNS 走 `/dev/bpf`。安装包有签名和公证，但仍要 root，以及一次完全磁盘访问授权，Endpoint Security 才会启动。

实验性的原因写得很具体：

- 没有镜像加载、脚本、WMI、服务、计划任务的对应物。
- 网络和 DNS 归因是尽力而为。抓包不是按进程挂钩，连接靠端口去对一份**最多每 250ms 重建一次**的套接字清单。DNS 事件不归因到进程。抓包绑在一块网卡上。
- YARA 内存扫描依赖 `task_for_pid`，系统限制很严。
- 主动响应会发 `SIGKILL`，但 SIP 保护的进程即使 root 也杀不掉。

## 三、它采集什么

三平台共有：

- 进程创建和退出、命令行、父子关系
- 带进程归因的网络活动（范围见上）
- 文件创建、修改、删除
- DNS 查询

Windows 多出来的：

- PowerShell 脚本块日志（4104）；模块日志（4103）只在主机打开 Module Logging 时存在
- WMI
- 服务创建和修改
- 计划任务注册
- 注册表修改，含值数据
- 镜像加载（DLL / 驱动）
- 一部分 Security 通道审计事件，受主机策略约束

归一化发生在规则评估之前。这让规则在原则上可移植，实践中不行：**规则只在 logsource 被采集、且引用的每个字段都有值时才开火。** 一篇 Windows 规则不会自动变成一条 Linux 检测。

## 四、检测怎么叠

```mermaid
flowchart TD
  RAW["原始遥测<br/>ETW / eBPF / ESF+/dev/bpf"] --> NORM["跨平台归一化"]
  NORM --> SIGMA["Sigma：单事件，然后关联窗口"]
  NORM --> YARA["YARA：进程启动的可执行文件<br/>合格落盘文件；内存扫描默认关"]
  NORM --> IOC["IOC：哈希、IP/CIDR、域名、路径正则"]
  SIGMA --> OUT["ECS NDJSON"]
  YARA --> OUT
  IOC --> OUT
  OUT --> SINK["SIEM / Elastic / OpenSearch / 文件"]
  NORM -.-> REC["录制后可回放步骤 3 到 6"]
```

- **Sigma** 是主层，在端点本地评估，不等到转发完成。关联规则在无状态匹配之后跑，可以做窗口聚合。关联状态在规则重载时重置，窗口内的事件会被忘掉。
- **YARA** 扫每个新进程的可执行文件，以及合格的落盘文件：非空，扩展名或签名属于支持的可执行文件、脚本、归档或文档；250ms 沉降；极端突发下扫描会被丢弃并计数。内存扫描默认关，必须显式打开。例外是 Linux `memfd` 执行，只要启用了 YARA 就总会排队做内存扫描。
- **IOC** 四类：文件哈希、IP 和 CIDR、域名、路径正则。哈希由后台工人对进程启动的可执行文件检查；其余三类对着事件字段内联检查。

## 五、告警长什么样

命中后写 ECS NDJSON。这篇给的例子是 Linux 上 `curl` 把文件下到 `/tmp/payload.sh`，字段包括 `ecs.version: 9.4.0`、`event.provider: ebpf`、`rule.id` 以 `sigma::` 开头、`edr.rule.engine: Sigma`、`edr.process.image_source: proc`。作者的意思是可以直接进 Elasticsearch / Logstash，不用再做一套字段映射。

首页的 whoami 示例用的是嵌套 JSON，和这里的扁平点分字段不是同一种写法。两种都出现在官网上，本文不把其中一种说成唯一的线上格式。

## 六、录一次，规则变了再回放

```bash
sudo ./rustinel capture --output session.ndjson
./rustinel replay session.ndjson
./rustinel replay session.ndjson --config candidate.toml
```

录制是 NDJSON 载荷加一份清单，清单记录这次录制是否完整。回放拒绝不完整的录制。回放是确定性的：结果变化代表检测变了，不是调度碰巧。Windows 录制可以在 Linux 或 macOS 上回放，因为 Sigma 路由看清单里的平台，不看回放所在的主机。

两条硬限制：回放跑 Sigma，以及内联的 IP、域名、路径 IOC；**跳过 YARA 和哈希 IOC**，因为录制里是事件，不是事件背后的文件，并且每次运行都会把这句话打出来。主动响应在回放中从不执行。

## 七、SigmaHQ 有多少能开火

测量日 2026-08-19，语料 SigmaHQ `da9bb07`，3783 条。作者写明后来修过若干阻碍，所以 Windows 的当前数字更高。对自己的规则包，用 `rustinel sigma doctor`。

| 平台 | 规则数 | 能开火 | 没有采集器 | 字段不可用 |
|------|--------|--------|------------|------------|
| Windows | 2875 | 2138（74.4%） | 448（15.6%） | 289（10.1%） |
| Linux | 248 | 177（71.4%） | 65（26.2%） | 6（2.4%） |
| macOS | 75 | 74（98.7%） | 0 | 1（1.3%） |

「能开火」指规则引用的每个字段都有真实传感器填充，规则**有能力**匹配，不是说它能抓住你的对手。其余 585 条指向云、网络和设备日志，端点传感器不声称覆盖。

## 八、它不是什么

- 不是完整 SIEM。它产出告警去喂 SIEM。
- 不是漏洞扫描器。
- 没有执行前阻断。可选响应引擎可以在告警后终止进程，三平台都有，但是事后杀掉。默认关闭，有 dry-run。
- 没有自保护。高权限攻击者可以停掉 ETW 会话、卸载 eBPF 程序，或杀掉 Agent。
- 没有舰队控制台或策略管理 UI。部署用你现有的工具。各平台有原生服务（SCM、systemd、launchd），以及诊断安装的 `doctor`。没有中心 UI。
- 没有内核驱动，因此看不见内核态 rootkit、易受攻击驱动的滥用，以及对遥测的直接篡改。ETW 没有 CreateRemoteThread 或 ProcessAccess 的等价物，注入类技术几乎留不下痕迹。

## 九、和周围工具的位置

文中点名 Wazuh、osquery、Falco、Sysmon、Velociraptor，说它们各自占不同位置，详细对照放在另一篇比较文里（本次链接里没有那篇的正文）。Linux 专文和 Windows 专文各自给了一张对照表，见对应翻译。

## 十、一句话

这是一个可以读源码的本地检测器：三套原生传感器、一套归一化模型、Sigma/YARA/IOC 在端点上跑、ECS 告警默认留在磁盘，并且公开写出了哪些 Sigma 规则根本没有数据可匹配。它不替代带内核驱动、防篡改和控制台的商业 EDR。
