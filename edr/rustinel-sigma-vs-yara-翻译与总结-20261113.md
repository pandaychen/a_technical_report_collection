# Sigma 与 YARA：端点检测里各用在哪 — 翻译与总结

> 原文：[Sigma Rules vs YARA: When to Use Each for Endpoint Detection](https://rustinel.io/blog/sigma-rules-vs-yara/)
> 原文更新：2026 年 10 月
> 翻译与总结：2026-11-13
> 归类：`edr` / 检测工程

## 一、这篇在说什么

Sigma 描述**发生了什么**：进程名、命令行、网络连接、注册表键。YARA 描述**东西长什么样**：字节序列、字符串、文件或内存的结构。两者互补。成熟的流水线用 Sigma 做事件流上的行为检测，用 YARA 做文件和进程内存上的内容检测。

## 二、对照

| | Sigma | YARA |
|--|-------|------|
| 匹配对象 | 事件和遥测 | 文件内容、进程内存、字节流 |
| 检测类型 | 行为 | 内容 |
| 格式 | YAML，有 detection 和 condition | 类 C，strings + condition |
| 可携带性 | 高。转换器生成各 SIEM 查询；也可以在端点直接评估 | 高。AV/EDR/沙箱普遍支持 |
| 社区 | SigmaHQ，数千条，检测工程社区 | VirusTotal、Malware Bazaar 和各情报团队 |
| 性能 | 低。对结构化字段评估 | 变化大。内存扫描或大文件在高事件率下吃 CPU，所以内存扫描通常要显式打开 |
| 误报调优 | 收紧字段条件，加排除 | 收紧字符串和字节模式。吵的规则跑起来贵 |
| 逃避面 | 改命令行、进程名、路径 | 改字符串、加壳、加密 |
| 最合适的用途 | 实时事件流里的技术和 TTP | 已知恶意软件、工具包、静态或内存中的文件 |

## 三、Sigma 强在哪

- 按 TTP 检测。`certutil -urlcache` 打的是技术，不是某一个文件。
- 事件到达时评估，不是定时扫描。
- 进程创建规则在模式已经归一化时，可以同时对 Windows ETW 和 Linux eBPF 用，不必改规则。是否命中仍取决于字段在不在。
- SigmaHQ 覆盖 Windows、Linux、云、网络设备，多数带 ATT&CK。
- YAML 可读，不必是语法专家才能评审。
- 可以做窗口关联：N 次失败登录后一次成功、一个进程拉起很多子进程。关联在无状态匹配之后评估。实现之间差别很大。Rustinel 的具体行为是：**规则重载时关联状态清空，打开的窗口里的事件被忘掉。**

另一个容易从告警量误判规则效果的点：很多引擎每个事件只报最高严重级别。低级别规则可以正确匹配几个月，告警流里一次都不出现。

文中的示例规则是 Windows 上 `certutil.exe` 以 `-urlcache`、`-f`、`http` 下载，级别 high，标签 `T1105`。规则库里同方向的 certutil 规则被放在 **Low / Hunting**，因为合法证书操作也会吵。示例和策展库的分级不是一回事。

## 四、YARA 强在哪

- 已知恶意软件家族、RAT、勒索软件投递器、C2 植入体，规则精确且现成。
- 运行时扫进程内存，抓注入的 shellcode、解包后的载荷、反射加载的 DLL。预期它是可选的，而且看权限：macOS 要 `task_for_pid`，被拒绝时静默返回空。
- 扫目录、隔离区或取证镜像，是标准狩猎和响应动作。
- 可以匹配加壳器和混淆器的结构特征，抓住故意改过以逃避哈希的载荷。
- 报告里公布的 YARA 可以直接丢进流水线。

文中的示例匹配 Cobalt Strike beacon 的字符串（`ReflectiveLoader`、`beacon.x64.dll`）和一段反射加载 stub 的字节。规则库里的 Cobalt Strike 规则是 Windows PE 上的静态匹配，并写明磁盘上的 beacon 通常是加壳的，只扫磁盘会漏，要打开 `scanner.yara_memory_*`。

## 五、叠在一起时的例子

作者用 Cobalt Strike 说明两层各自贡献什么：

1. Sigma 命中无参数的 `rundll32.exe`，这是常见的 staging / spawnto 形态。规则库里这条是 Medium：「Rundll32 Execution Without Standard Arguments」。
2. 分析员转到该进程及其内存。
3. 内存 YARA 命中反射加载器模式。
4. 行为层和内容层独立确认同一威胁。
5. YARA 提供制品证据，Sigma 提供时间线。

YARA 看不见纯文件不落地的行为。Sigma 看不见躺在磁盘上、还没执行的载荷。内存扫描关掉时，反射加载这一支也不在。

## 六、Rustinel 实际怎么跑这两层

```mermaid
flowchart TD
  EV["归一化事件"] --> SIG["Sigma 实时匹配字段"]
  SIG --> CORR["关联规则，按窗口聚合"]
  EV --> FS["进程启动：扫该可执行文件"]
  EV --> WF["合格的文件写入：250ms 后扫描"]
  EV --> MEM["内存扫描：默认关<br/>Linux memfd 执行除外，启用 YARA 时必扫"]
  SIG --> ALERT["同一条 ECS NDJSON<br/>edr.rule.engine = Sigma / Yara / Ioc"]
  CORR --> ALERT
  FS --> ALERT
  WF --> ALERT
  MEM --> ALERT
```

YARA 文件扫描的范围：

- 每个新进程的可执行文件。
- 写入的文件要非空，扩展名或签名属于支持的可执行文件、脚本、归档或文档，等待 250ms 再扫。
- 结果按文件缓存，内容不变只扫一次。受信任路径前缀跳过。
- 内存扫描默认关。打开后，进程启动事件把进程身份放进一个有界工人队列，短暂等待加壳器解包，然后扫私有可读区域。映像支持的区域排除在外，用来限开销和误报。
- 每条 YARA 命中都以 **critical** 发出。

落盘扫描的边界（原文认为必须单独写明）：

- 没有文件身份的跳过。
- 网络卷上的文件不扫。
- 不支持的扩展名、又没有识别出的签名，跳过。
- 8192 的作业队列满了，新文件被丢弃，计数在 `artifact_resolver.written_file_dropped`，`rustinel doctor` 把它报成检测缺口。
- Windows 上，事件后几毫秒内被替换的文件，不会被识别成一次替换。

作者的建议：把落盘 YARA 当成对普通投递的强覆盖；如果威胁模型里的对手能和传感器赛跑，再保留一次定时的文件系统扫描。

## 七、从零开始时作者的顺序

1. 先 Sigma。用 SigmaHQ 覆盖常见 ATT&CK，再按环境调。
2. 再加 YARA 做文件，负担得起再加内存扫描。先用情报源的社区规则，再为相关威胁写自己的。
3. 两套都当成活的规则集。Sigma 随环境变，YARA 随样本变。
4. 都打上 ATT&CK，用来看杀伤链上的空档。

## 八、一句话

Sigma 打行为，YARA 打制品。在 Rustinel 里 YARA 不在热路径上，默认不扫内存，落盘扫描有 8192 的队列和一批明确跳过的情况；所有 YARA 命中都记成 critical。告警量不能用来证明低级别 Sigma 没有在匹配。
