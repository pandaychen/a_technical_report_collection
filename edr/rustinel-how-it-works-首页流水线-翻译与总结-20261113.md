# Rustinel 首页「如何工作」翻译与总结

> 原文：[Rustinel 首页 How it works](https://rustinel.io/#how-it-works)
> 翻译与总结：2026-11-13
> 归类：`edr` / 产品定位
> 页脚版本：v1.9.1，Apache 2.0
> 说明：首页是产品叙述，缺口细节以 2026-09 / 2026-10 的博客和平台页为准。首页 Linux 网络一段没有写「只有出站 connect」。

## 一、这篇在说什么

首页把同一套检测引擎拆成三种用法，并给出从操作系统事件到磁盘告警的可见路径。口号是告警默认留在本地，没有必需的控制面。

## 二、三种用法

| 用法 | 做什么 | 给谁 |
|------|--------|------|
| 自托管端点检测 | 作为原生服务持续跑，本地评估，本地存告警，只转发环境要求的那部分 | 私有服务器、主权基础设施、隔离网、小型安全团队、已经有 SIEM 的组织 |
| 检测工程 | 先捕获端点行为，改规则，再用**同一检测器**回放 | `rustinel capture` 然后 `rustinel replay recording.ndjson` |
| 嵌入式检测引擎 | 放进沙箱、DFIR 设备、安全平台或内部防御系统，消费开放的 ECS 告警 | 不想再做一套专有传感器和规则引擎的人 |

## 三、四步流水线

```mermaid
flowchart LR
  C["1 Collect<br/>Windows: ETW + 事件日志<br/>Linux: eBPF<br/>macOS: ESF + /dev/bpf"] --> N["2 Normalize<br/>Sysmon 风格字段<br/>进程上下文 / DNS 缓存<br/>SID 解析 / 连接聚合"]
  N --> D["3 Detect<br/>Sigma · YARA · IOC<br/>规则与指标热加载"]
  D --> A["4 Alert<br/>ECS NDJSON<br/>默认本地磁盘"]
```

采集不经过第三方 Agent，也不为了采集把数据送出主机。归一化在任何检测器看到事件之前完成。检测三层都在端点上：行为规则、文件和内存签名、指标匹配。告警是本地的行分隔 JSON，可以用现有 shipper 收走，也可以由自己的程序消费。

首页给出的告警片段是嵌套对象：

```json
{
  "@timestamp": "2026-05-18T12:00:05.000Z",
  "rule": { "name": "Whoami Execution" },
  "event": { "severity": 3, "kind": "alert" },
  "process": {
    "name": "whoami",
    "executable": "/usr/bin/whoami",
    "parent": { "name": "bash" }
  }
}
```

博客里的示例是扁平 ECS 点分字段，并带 `ecs.version: 9.4.0`。两种示例都在官网上，形状并不相同。录制文件还是第三种结构，见回放专文。

## 四、三平台在首页上的边界

| 平台 | 状态 | 传感器 | 首页列出的覆盖 |
|------|------|--------|----------------|
| Windows | 稳定 | ETW + 事件日志 | 三平台里最宽：进程、网络、文件、注册表、镜像加载、DNS、PowerShell 脚本体、WMI、服务、计划任务 |
| Linux | 稳定 | eBPF，内核 5.8+ | 进程、网络、文件、DNS。musl 静态构建，无内核模块，无 DKMS。面向无头服务器、工作站、VM、实验主机 |
| macOS | 实验 | Endpoint Security + `/dev/bpf` | 进程、文件、网络、DNS。已签名和公证。Endpoint Security 要先给完全磁盘访问 |

首页写明：流水线共享，规则兼容性取决于各操作系统实际提供的遥测，所以一条 Windows 注册表规则在 Linux 上没有东西可匹配。

## 五、规则格式与规则包

没有专有规则语言。

- **Sigma**：对归一化事件评估，字段名是 Sysmon 风格，支持修饰符，热加载。
- **YARA**：进程启动时扫可执行文件；合格的落盘文件也扫；可选内存扫描针对加壳载荷。扫描不在事件热路径上。
- **IOC**：纯文本指标文件，哈希、地址、域名、路径，便于从自己的情报源自动化。

首页数字：**120 条规则，71 个 ATT&CK 技术，8 个 pack**。

| 默认包 | 定位 | 规模 |
|--------|------|------|
| Linux Essential | 低噪声、高置信，默认可开 | 10 条检测，11 个技术 |
| Windows Essential | 同上 | 19 条检测，18 个技术 |

Advanced 和 Hunting 包是在默认包之上加宽，需要自己调。首页没有列出这 10 / 19 条具体是哪些。

## 六、Capture / Replay 在首页上的闭环

```mermaid
flowchart TD
  A["1 在实验机或已运行 Rustinel 的端点上产生行为"] --> B["2 capture 录下检测器看到的那条归一化流<br/>发生在检测之前"]
  B --> C["3 改 Sigma、调过滤、加指标"]
  C --> D["4 replay 走和在线事件相同的检测服务"]
  D --> E["5 比较告警，再部署"]
```

首页示例里，回放对「Linux Reverse Shell via /dev/tcp」打出 Sigma 匹配，并写明 active response skipped。

四条边界：

- 回放按构造可复现，不用再跑恶意样本或脆弱的手工步骤。
- 回放不做主动响应，也不写进在线告警目录。
- 运行日志、在线告警、录制、回放结果彼此分开。
- 因为事件已经归一化，一份 Windows 录制可以在另一套受支持的系统上分析。在线防护和回放共用同一个检测服务。

## 七、默认私有，集成是可选的

Sigma、YARA、IOC 在自己的基础设施上执行，没有遥测被送去打分。存储是本地行分隔 JSON。代码范围覆盖采集、归一化、检测、输出，协议 Apache 2.0。

ECS NDJSON 可以接到 Elastic SIEM、Splunk、OpenSearch、Microsoft Sentinel、Wazuh，或任意 NDJSON 管道。接上去是开关，不是运行条件。

## 八、首页自己划的边界

提供：

- Windows、Linux、macOS 原生传感器
- 本地 Sigma、YARA、IOC
- 开放格式的本地结构化告警
- 服务管理、Capture、Replay

不提供：

- SaaS 舰队管理控制台
- 托管检测与响应
- 内核级防篡改
- 对高权限攻击者的预防保证

作者写明：足够高权限的攻击者可以干扰任何用户态检测器，Rustinel 把这个取舍写出来，而不是藏在黑盒后面。

## 九、首页给出的启动方式

Linux / macOS 文档中的评估命令是：

```bash
curl -fsSL https://rustinel.io/install.sh | sh -s -- --run
```

留下服务：`sudo rustinel setup --yes`。检查：`rustinel doctor`。macOS 仍是实验性的，Endpoint Security 需要一次完全磁盘访问授权。首页也指向发布包和源码构建，作为不走安装脚本的路径。

内置演示规则会在第一次执行 `whoami` 时触发。

## 十、一句话

首页描述的是一条可以检查的本地流水线：原生采集、共享事件模型、端点上的 Sigma/YARA/IOC、默认本地的 ECS 告警，外加 capture/replay。平台差异和静默缺口不在这页展开。
