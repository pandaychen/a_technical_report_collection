# 平台支持与遥测覆盖翻译与总结

> 原文：[Platform Support and Telemetry Coverage](https://rustinel.io/platforms/)
> 原文更新：2026 年 9 月
> 翻译与总结：2026-11-13
> 归类：`edr` / 平台遥测
> 说明：这页写「采了什么、哪些 Sigma logsource 有数据」。路径截断、UID 语义、入站连接缺失，写在 2026-10 的博客里，不在这页。

## 一、这篇在说什么

三个操作系统各有一个原生传感器，之后进入同一条归一化、检测、告警流水线。这页的用途是事先判断一条规则有没有东西可匹配。传感器一旦吐出原始事件，后面的归一化、Sigma、YARA、IOC、ECS 输出在各平台上相同。

## 二、Windows

| 项 | 内容 |
|----|------|
| 传感器 | ETW 和 Windows 事件日志 |
| 权限 | Administrator |
| 系统 | Windows 10/11，Server 2016+ |
| 状态 | 稳定 |

三平台里覆盖最宽，也是唯一提供注册表、镜像加载和 PowerShell 脚本体的平台。公开 Sigma 内容有很大一块依赖这些。

- 带父进程关联的进程执行
- 镜像加载（DLL）
- 网络连接，源和目的都有
- 文件创建、删除、重命名、变更
- 注册表键和值
- DNS 查询和解析结果
- PowerShell 脚本体
- WMI 事件订阅
- 服务和计划任务创建

## 三、Linux

| 项 | 内容 |
|----|------|
| 传感器 | eBPF |
| 权限 | root 或 `CAP_BPF` |
| 系统 | 内核 5.8+，且要有 BTF |
| 状态 | 稳定 |

通过 Aya 加载 eBPF，挂在 sched tracepoint 和系统调用 kprobe 上。对 x86_64 和 ARM64 做 musl 静态编译，不需要 DKMS，也不加载内核模块。

- 进程执行和退出（sched tracepoint）
- 网络 connect（`sys_enter_connect`）
- 文件创建、删除、重命名（`openat`、`unlinkat`、`renameat`）
- DNS 查询，在用户态观察
- x86_64 与 ARM64 的 musl 静态构建

Linux 上不适用的是注册表和 PowerShell 脚本体，那是 Windows 概念。DNS 响应富化标为计划中。

这页的权限只写了 `CAP_BPF`。Linux 专文写的是 `CAP_BPF` + `CAP_PERFMON` + `CAP_NET_ADMIN`，或者 `CAP_SYS_ADMIN`。部署时以专文的三项能力为准，不要只授 `CAP_BPF`。

「DNS query observation from userspace」没有说明是 uprobe 到 `getaddrinfo`，还是用户态解析内核看到的报文。Linux 专文把范围收成 **UDP 53 明文**。响应不解析，DoT/DoH/DNS-over-TCP 看不见。

## 四、macOS

| 项 | 内容 |
|----|------|
| 传感器 | Endpoint Security 和 `/dev/bpf` |
| 权限 | root，以及完全磁盘访问 |
| 系统 | macOS 11+ |
| 状态 | 实验 |

发布包已签名和公证。实验性来自平台签名、权限和进程归因约束。未授予完全磁盘访问之前，Endpoint Security 不会启动。

- 进程执行和退出（Endpoint Security）
- 文件创建、删除、重命名、变更（ESF）
- 网络连接（`/dev/bpf`，PID 归因为尽力而为）
- DNS 查询（`/dev/bpf` 抓 53 端口）
- 文件 YARA 扫描

没有注册表和镜像加载。按进程的 DNS 归因标为计划中。内存扫描受 `task_for_pid` 限制。

## 五、Sigma logsource 矩阵

原文用勾和 N/A。N/A 表示这个 logsource 在该平台上不是缺失的采集器，而是操作系统没有这个概念。

| logsource | Windows ETW | Linux eBPF | macOS ESF |
|-----------|-------------|------------|-----------|
| process_creation | 有 | 有 | 有 |
| network_connection | 有 | 有 | 有 |
| file_event / file_create / file_delete / file_change / file_rename | 有 | 有 | 有 |
| dns_query | 有 | 有 | 有 |
| registry_event / registry_* | 有 | 不适用 | 不适用 |
| image_load | 有 | 不适用 | 不适用 |
| ps_script | 有 | 不适用 | 不适用 |
| wmi_event | 有 | 不适用 | 不适用 |
| service_creation | 有 | 不适用 | 不适用 |
| task_creation | 有 | 不适用 | 不适用 |

macOS 的网络和 DNS 是尽力而为的进程归因。矩阵上的「有」只表示这个 logsource 族有事件，不表示字段和 Windows 一样全。

```mermaid
flowchart TB
  subgraph shared [三平台都有事件的 logsource]
    P[process_creation]
    N[network_connection]
    F[file_*]
    D[dns_query]
  end
  subgraph winonly [仅 Windows]
    R[registry_*]
    I[image_load]
    PS[ps_script]
    W[wmi_event]
    S[service_creation]
    T[task_creation]
  end
```

## 六、读这张表时不要漏掉的限定

- Linux 的 `network_connection` 在矩阵里是「有」。2026-10 专文把它收成出站 `connect()`，`Initiated: false` 没有事件可匹配。规则库又写 1.6.0 的 fexit 会上报 accepted connection。矩阵上的勾不能当成双向连接可见。
- `file_event` 和 `file_delete` 在 Sigma 里不是包含关系。Linux 历史文件规则专门写了：删除不是 `file_event` 的成员，挂在 `file_event` 上的规则永远看不见删除。矩阵两行都勾着，规则作者仍要选对类别。
- 规则跨平台「不用修改」这句话，原文的条件是 logsource 族该平台会发。字段没填上时，规则加载成功也不会命中。那部分在覆盖率测量和静默失效两篇里。

## 七、一句话

平台页是一张采集清单和 logsource 对照表：Windows 独有注册表、镜像加载、PowerShell、WMI、服务和计划任务；Linux 是 Aya eBPF 加四个钩子族；macOS 是实验性的 ESF 加抓包。勾选表示「有这类事件」，不表示字段语义和另一平台相同。
