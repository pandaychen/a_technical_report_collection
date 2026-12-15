# Rustinel 官方检测规则库翻译与总结

> 原文：[Rustinel Detection Rules](https://rustinel.io/rules/)
> 翻译与总结：2026-11-13
> 归类：`edr` / 规则库
> 页脚版本：v1.9.1，Apache 2.0
> 说明：页面是策展目录，不是 SigmaHQ。120 条全部在下面的表里。正文里暴露传感器语义的句子单独抽出，那些句子比规则标题更有工程价值。每条规则的 Sigma/YARA 全文在 [rules/](rules/README.md)，来源是规则仓库 `7ab0082`，不是本页改写。

## 一、页面在说什么

官方策展库，给 Rustinel 加载的开源端点检测：Sigma、YARA、IOC，覆盖 Windows、Linux、macOS，每条映射 MITRE ATT&CK。

页面标注：

| 项 | 数 |
|----|----|
| 检测 | 120 |
| ATT&CK 技术 | 71 |
| 策展 pack | 8 |
| 平台 | 3 |

首页另给默认包规模，但**这页没有公布 pack 成员**：Linux Essential 10 条检测 / 11 个技术，Windows Essential 19 条检测 / 18 个技术。下面只在规则正文明确写出 Essential、Advanced 或 Hunting 时才标注，其余不猜测归属。

按平台和引擎拆开（从页面 120 条标题点出）：

| 平台 | Sigma | YARA | 合计 |
|------|-------|------|------|
| Windows | 59 | 5 | 64 |
| Linux | 28 | 3 | 31 |
| macOS | 24 | 1 | 25 |

Windows Sigma 里 Critical 2、High 32、Medium 18、Low 5、Informational 2。Linux Sigma 里 High 12、Medium 14、Low 1、Informational 1。macOS Sigma 里 High 8、Medium 15、Informational 1。YARA 没有 Critical：Windows High 4 + Low 1，Linux High 2 + Low 1，macOS Low 1。

同一事件多条规则命中时只报最高严重级别。所以 Low 的「重命名系统二进制」是故意放低的：更具体的规则会先把告警占掉。

## 二、规则正文暴露的传感器语义

这些不是营销句，是规则说明里对字段和行为的限定。和 2026-10 博客冲突的地方照录，不裁定。

### Linux

- **`authorized_keys`。** 上报创建、重命名到该文件之上，以及 `file_event` 上的写打开（`O_WRONLY`、`O_RDWR`、`O_TRUNC`、`O_APPEND`）。原地 `echo key >> authorized_keys` 能看见，不只有整文件重写。
- **历史文件删除必须用 `file_delete`。** `O_APPEND` / `O_TRUNC` 打开在通用 `file_event` 上是 Modify，每个交互式 shell 退出保存历史都会产生。挂在 `file_event` 上的同名规则会在正常使用时响，并且说不出篡改。删除不是 `file_event` 的成员。
- **历史文件改名看 `SourceFilename`。** 只有被移动的那个文件是历史文件才命中。zsh 默认 `HIST_SAVE_BY_COPY`：写临时文件再重命名**到** `.zsh_history` 上，源是临时文件，不命中。这正是以前 `file_event` 规则误报的正常路径。
- **原地摧毁历史只在命令行上可见。** `shred`、`truncate -s 0`、`cat /dev/null >`、把历史文件符号链接到 `/dev/null`，都不产生删除或重命名，写出的内容和 shell 正常保存无法区分。历史文件必须字面出现在命令行上，经 `"$HISTFILE"` 间接引用不匹配。macOS 没有 `shred`，`rm -P` 留下删除事件，由删除规则接住。
- **SUID root shell。** effective UID 为 0 且 real UID 不是 root。普通 `sudo` 和 `su` 会把 real UID 也设成 root，所以不匹配。依赖 **v1.6.0 起填充的凭据字段**。2026-10 博客仍写 Sigma 的 `User` 是 real UID（测量 `euid=0` 时 `User=1000`）。两句可以同时成立，但字段名没有给出。
- **内核模块规则不是模块加载事件。** `insmod` 的参数是路径，命令行上出现可写路径即信号。`modprobe` 通常收模块名，只有拿到这些路径下的 `.ko`，或用 `-C` / `--config` 指向那里的配置文件时才匹配。
- **nc/socat 的 `-e` 依赖命令行。** Linux 上 `CommandLine` 是尽力而为的 `/proc` 富化。极短生命周期的 nc/socat 可能只被网络侧的对应规则接住。没有 `-e` 的 OpenBSD nc（Debian/Ubuntu 默认）用命名管道中继，匹配的是跑管道的 shell，不是 nc 自己那条无害命令行。
- **shell 出站连接。** 要求 `Initiated=true`，以便排除 **1.6.0+ fexit 层上报的 accepted connection**。事件只证明 shell 进程向非私有、非保留地址打开了连接，不证明协议、数据传输或 C2。内核丢弃被拒绝的 connect，以及 IPv4 回环和 `::1`，失败尝试看不见。这句和 2026-10「没有 accept()」的博客冲突。
- **UID 0 后门。** 必须出现 UID 本身。`-o` / `--non-unique` 只是允许重复 UID，对其他 UID 也常规，单独出现不匹配。
- **`/dev/tcp` 反弹 shell。** 只匹配 bash 和 ksh93，不匹配 dash、busybox ash、zsh。经 `sh -c` 拉起的，仍打在它启动的 bash 上。这是命令行证据。
- **ld.so.preload。** 检测的是该文件被创建。默认不存在，创建是强信号。不是动态链接器事件本身。

### Windows

- **注册表 `TargetObject` = 键路径 + 值名（`key\value`），`Details` = 写入的值数据。** IFEO 的 Debugger 和 MonitorProcess 按值名精确匹配；GlobalFlag 只有 DWORD `0x200` 才匹配。Defender 的 `Disable*` 必须是 DWORD 1，写回 0 不匹配。WDigest 非零才匹配，写回 0（安全默认）忽略。Run 键路径带尾部分隔符匹配，只有 `registry_set` 能触发，写入的命令在 `Details`。
- **Winlogon。** `Shell` 和 `Userinit` 设成 Windows 默认值（`explorer.exe` 和 `C:\Windows\system32\userinit.exe,`）时忽略。其他值，以及任何 `Taskman` 或 `Notify` 写入，都匹配。
- **AMSI 提供程序删除**走 `registry_delete`，`TargetObject` 是被删的键路径，或键路径加值名。
- **计划任务。** 事件 106 的狩猎规则写明 `TaskContent` 不填充，只有任务名和注册用户，不能区分良性更新器和恶意任务。高危规则看 Security 4698/4702 的任务定义 XML。4698 需要审计子类 “Other Object Access Events”，Windows 默认关闭：`auditpol /set /subcategory:"Other Object Access Events" /success:enable`。
- **服务 4697** 需要 “Security System Extension”，同样默认关闭。
- **1102（安全日志被清除）不论审计策略都会写**，不需要额外配置。`Subject*` 字段指出是谁清的。命令行规则看不见脚本文件内部或已经在跑的 PowerShell 会话里的清除，那需要脚本块日志。
- **4720** 需要 “User Account Management”（成功审计默认开）。它自己只是狩猎线索，也是「创建账号并加入特权组」关联的基事件。关联按 `SubjectLogonId` 分组，十分钟内同一登录会话既创建用户（4720）又加入特权组。无关管理员不会并到一起。还需要 “Security Group Management”。
- **加入特权组**按组 SID 匹配（本地 Administrators `S-1-5-32-544`，域管 / 架构管 / 企业管 SID 以 `-512`、`-518`、`-519` 结尾），所以本地化 Windows 上仍成立。成功审计的 “Security Group Management” 默认开。
- **4719** 只匹配移除成功或失败审计（`%%8448`、`%%8450`）。加上审计不匹配。所在子类 “Audit Policy Change” 默认对成功开启。
- **4794 DSRM** 需要 “User Account Management”。**4765/4766 SID History** 只在域控制器上，同样需要该子类。
- **Defender 5001/5007** 读 `Microsoft-Windows-Windows Defender/Operational`，通道要自行确认已启用。5001 不论用什么方式关掉实时保护都会写，包括用户在 Windows 安全应用里关掉。
- **WMI 5861** 只看见新的绑定。传感器启动前已经存在的绑定不会被枚举。订阅规则看的是 WMI 操作字段里的持久化相关类，不是某个固定的 EventType 形状。
- **时间戳规则**写明 Rustinel **不填充** `CreationUtcTime` 和 `PreviousCreationUtcTime`，新旧时间在这里不能比较。
- **出站 LOLBin 连接**要求 `Initiated=true`，入站不能匹配。事件没有父进程，也没有命令行。Windows 从内核网络提供程序上报连接尝试，包括后来失败的。只证明进程打开了连接，不证明协议、成功连接、数据传输或 C2。
- **PowerShell 4103** 要求 Module Logging 且 `ModuleNames=*`。只有 Windows PowerShell 5.1，不采集 `pwsh`。匹配的是 `Payload` 里的参数绑定，所以本地化 Windows 上、以及控制台 / ISE / 远程 / 脚本文件都成立。4104 脚本块规则要求调用语法，单独出现 cmdlet 名字不够，因为模块清单和帮助文本会列出这些名字。
- **编码 PowerShell**把 `-EncodedCommand` 的各种可接受前缀当成完整参数匹配（`-e`、`-ec`、从 `-en` 起的前缀），所以 `-Encoding`、`-EncodedArguments` 不匹配。
- **批量重命名**是关联：一分钟内同一进程至少 50 个文件改成勒索软件风格扩展名。单条重命名是 Informational 基规则，两条一起加载。随机或未列出的扩展名看不见。阈值可调。
- **CVE 审计**是应用程序日志里 `Microsoft-Windows-Audit-CVE` 的事件 1，`Data` 里有 CVE 编号。只有安装了引入该 CVE 审计的补丁才会写。提供程序只记录真实的利用尝试。

### macOS

- **浏览器凭据库、TCC.db、钥匙串**都是命令行证据，不是文件访问。Rustinel 看见的是被启动进程的 argv。窃取程序用自己的代码打开这些文件、而不是再起一个 shell 时，这里看不见。反过来，命令行点了路径但没有读，TCC 规则仍会匹配。
- **TCC 规则曾经是 Essential、级别 high，匹配任意含 `TCC.db` 的命令行**，`grep TCC.db` 也会响。现在是 Advanced，并且加了工具门槛。标题改成描述所观察的东西。
- **未签名或 ad-hoc 签名、从暂存目录执行。** Endpoint Security 在 exec 时给出签名上下文。Apple 芯片上的编译器会给链接产物做 ad-hoc 签名，所以从临时目录跑构建输出也会匹配。有 Team ID 的开发者签名或 Apple 平台二进制排除在外，这也意味着用偷来或买来的开发者证书签名的载荷不会被这条接住。`/tmp` 和 `/var/tmp` 会解析成 `/private/...`，两种形式都匹配。旧版不看签名、还声称伪装（T1036），遥测并不显示伪装。
- **LaunchAgents / LaunchDaemons 的 plist。** Endpoint Security 在文件关闭时报告写入，新文件和重写都会响，不表示该项已被加载。加载看 `launchctl` 规则。`load` 和 `bootstrap` 按子命令匹配，不是子串，所以 `unload` 和 `launchctl list` 不匹配。命令行表示请求，不表示 launchd 接受了作业。
- **隔离属性。** 只看 `xattr` 命令行。属性是否存在、文件是什么，都观察不到。全系统 `spctl --master-disable` 是另一条、更少见的 Essential 级规则。
- **shell 出站连接不报告方向（没有 `Initiated`）**，所以接受的连接排不掉；shell 接受连接本身就不寻常。网络事件的进程归因从 **1.7.0** 起可靠。这条写：Apple 自带 `/bin/bash` **没有** `/dev/tcp`，常见触发是 Homebrew 或拷贝来的 bash。同页的「macOS Reverse Shell via /dev/tcp」写 Apple 的 `/bin/bash`（以及同一二进制的 `/bin/sh`）**支持** `/dev/tcp`。两句冲突。
- **osascript 隐藏应答对话框**显示的是「请求了提示」，不是用户输入了什么、送到了哪里。
- **DNS 隧道**只证明名字被解析，不证明随后有流量。

## 三、Linux 31 条

| 级别 | 引擎 | 规则 | ATT&CK | 在检测什么 |
|------|------|------|--------|------------|
| High | Sigma | Backdoor Account Creation (Duplicate UID 0) | T1136.001 | `useradd` / `usermod` 把 UID 设为 0 |
| High | Sigma | Dynamic Linker Hijacking via ld.so.preload | T1574.006 | 创建 `/etc/ld.so.preload` |
| High | Sigma | Kernel Module Load from Suspicious Path | T1014, T1547.006 | 从 `/tmp`、`/dev/shm`、`/var/tmp`、`/home` 加载模块；看的是 insmod/modprobe 命令行 |
| High | Sigma | Linux Reverse Shell via /dev/tcp | T1059.004, T1105 | bash/ksh93 的 `/dev/tcp` 交互反弹 shell。正文写适合 Essential |
| High | Sigma | Linux Web Server Spawning Interactive Shell | T1059.004, T1505.003 | nginx、apache、php-fpm、java 等拉起 shell |
| High | Sigma | Mass File Rename to Ransomware-Style Extension (Linux) | T1486 | 关联：同一进程 1 分钟内至少 50 次勒索软件扩展名重命名 |
| High | Sigma | Netcat or Socat Reverse Shell Execution | T1059.004, T1071 | `nc -e` / `socat EXEC:`，以及没有 `-e` 时的 mkfifo 中继 |
| High | Sigma | Shell Running as Root Through a SUID Binary | T1548.001 | euid 0 且 ruid 非 root 的 shell。要 v1.6.0 凭据字段 |
| High | Sigma | SSH authorized_keys Written | T1098.004 | 对 authorized_keys 的创建、覆盖重命名、写打开 |
| High | Sigma | SSH Daemon Configuration Tampering | T1098.004, T1562.001 | 非包管理器写入 sshd 配置 |
| High | Sigma | Sudoers Configuration Tampering | T1548.003 | 非包管理器写入 sudoers 或 sudoers.d |
| High | Sigma | Webshell Written by Web-Server Process | T1505.003 | Web 进程写入 `.php` / `.jsp` / `.war` 等。和「拉起 shell」互补，一个在落地时，一个在使用时 |
| High | YARA | Msfvenom Meterpreter Stager | T1105 | ELF 里的 Metasploit/Mettle 阶段标记。静态匹配，不证明已执行 |
| High | YARA | Sliver Implant | T1219 | ELF 里的 sliverpb 包标记加 RPC/传输标记。加壳或 garble 的 Go 植入不匹配 |
| Medium | Sigma | Base64-Decode Piped to Shell | T1027, T1059.004 | base64 解码后直接送进 shell |
| Medium | Sigma | Cron Job Persistence | T1053.003 | 系统 cron 目录或用户 crontab 池里新建条目。正文写 Advanced，软件包也会丢 cron |
| Medium | Sigma | DNS Query to Tunnel Service (Linux) | T1090, T1572 | 解析 ngrok、Cloudflare quick tunnel、serveo、localtunnel、pinggy、bore |
| Medium | Sigma | Linux Download and Execute Piped to Shell | T1059.004, T1105 | curl/wget 管道进解释器。正文写 Advanced |
| Medium | Sigma | Outbound Network Connection from Shell Binary | T1059.004 | shell 向公网地址主动连接。命令行竞赛失败时的安全网 |
| Medium | Sigma | Security Service Stop (auditd / AppArmor / SELinux / EDR) | T1562.001 | systemctl 停止/禁用/mask 安全服务，或 `setenforce 0` |
| Medium | Sigma | Shell History Destroyed in Place | T1070.003 | 清空或覆盖历史，而不是删除 |
| Medium | Sigma | Shell History File Deleted | T1070.003 | 删除 `.bash_history` 等。限定 `file_delete` |
| Medium | Sigma | Shell History File Renamed Away | T1070.003 | 把历史文件移走。看 `SourceFilename` |
| Medium | Sigma | Shell Profile / RC File Persistence | T1546.004 | 用户 rc 或 `/etc/profile.d`。正文写 Advanced |
| Medium | Sigma | SUID/SGID Bit Added via chmod | T1548.001 | `chmod` 设置 setuid/setgid。和上面的「执行 SUID shell」是一对 |
| Medium | Sigma | System Log Clearing (journal and /var/log) | T1070.002 | vacuum 日志，或删除/截断/粉碎 `/var/log` |
| Medium | Sigma | Systemd Unit Persistence | T1543.002 | 在系统或用户单元目录创建 service/timer/socket。正文写 Advanced |
| Medium | Sigma | udev Rules Persistence | T1547 | 创建或修改 udev 规则。正文点名 sedexp 一类在用，并说这是 cron/systemd/preload/ssh/profile 之外的缺口 |
| Low | Sigma | Execution from World-Writable / Temporary Directory (Hunting) | T1059.004 | 从 `/tmp`、`/var/tmp`、`/dev/shm` 执行。狩猎线索，构建和容器入口也会 |
| Low | YARA | XMRig Coinminer | T1496 | 至少两类独立标记。只证明磁盘上有矿工程序，不证明未授权 |
| Info | Sigma | File Renamed to Ransomware-Style Extension (Linux) | T1486 | 批量重命名关联的基规则。单次命中是普通的 |

Linux 这 31 条里，没有 ptrace 规则，没有库加载规则，没有入站连接规则。内核模块和动态链接器劫持都落在进程命令行或文件创建上。这和「公开 SigmaHQ 里模块加载类解锁数为 0」不矛盾：表里这些是他们自己写的规则。

## 四、Windows 64 条

### Critical / High

| 级别 | 引擎 | 规则 | ATT&CK | 在检测什么 |
|------|------|------|--------|------------|
| Critical | Sigma | LSASS Memory Dump via comsvcs.dll MiniDump | T1003.001 | rundll32 调用 comsvcs MiniDump，含序号 #24 及补零、负回绕写法 |
| Critical | Sigma | LSASS Memory Dump via Procdump | T1003.001 | Procdump 转储 LSASS，认 OriginalFileName，改名仍中；要有转储类型开关 |
| High | Sigma | Account Created and Added to Privileged Group | T1098, T1136.001 | 关联：同一 SubjectLogonId，10 分钟内 4720 且加入特权组 |
| High | Sigma | NTDS.dit Extraction via ntdsutil IFM | T1003.003 | ntdsutil 创建 IFM |
| High | Sigma | AMSI Bypass Pattern in PowerShell ScriptBlock | T1562.001 | 名字加上反射或内存写。要 4104 |
| High | Sigma | Boot Recovery Tampering via bcdedit or wbadmin | T1490 | 关掉自动修复，或删备份目录 / 系统状态备份 |
| High | Sigma | DSRM Administrator Password Set | T1098 | 安全事件 4794 |
| High | Sigma | IFEO Debugger or SilentProcessExit Hijack | T1546.008, T1546.012 | IFEO Debugger、GlobalFlag 0x200、SilentProcessExit |
| High | Sigma | Known Offensive PowerShell Cmdlet Invoked | T1059.001 | 4103 里的 Invoke-Mimikatz 等。改名函数可逃避。只要 5.1 |
| High | Sigma | Defender Real-Time Protection Disabled | T1562.001 | Defender Operational 5001 |
| High | Sigma | Defender Tampering via Registry | T1562.001 | Disable* 设为 DWORD 1 |
| High | Sigma | Defender Weakened via PowerShell Cmdlet | T1562.001 | 4103 里 Add/Set-MpPreference 加排除或关保护 |
| High | Sigma | Mass File Rename to Ransomware-Style Extension | T1486 | 1 分钟 50 个文件，按 PID 关联 |
| High | Sigma | NTDS.dit Copied or Accessed with a File Tool | T1003.003 | esentutl /y|/vss，或 robocopy/xcopy/powershell 复制 |
| High | Sigma | Office Application Spawning a Command Shell | T1059, T1566.001 | Office 拉起命令解释器或脚本宿主 |
| High | Sigma | PowerShell Download-and-Execute Cradle | T1059.001, T1105 | 下载后 iex。正文写 Advanced。要 4104 |
| High | Sigma | Registry Hive Dump via reg.exe save | T1003.002 | reg save SAM/SYSTEM/SECURITY |
| High | Sigma | Regsvr32 Remote Scriptlet (Squiblydoo) | T1218.010 | regsvr32 加载远程或 UNC scrobj |
| High | Sigma | Scheduled Task Registered With Suspicious Action | T1053.005 | 4698/4702 的任务 XML 里有脚本宿主加可疑载荷。审计子类默认关 |
| High | Sigma | Security Event Log Cleared | T1070.001 | 1102，与审计策略无关 |
| High | Sigma | Security Service Stop or Disable via sc or net | T1562.001 | sc/net 停、禁用或删除 Defender、Sysmon 或常见第三方 EDR |
| High | Sigma | Service Installed With Suspicious Binary Path (4697) | T1543.003, T1569.002 | 4697 的二进制是脚本宿主、COMSPEC 或用户可写目录。审计子类默认关 |
| High | Sigma | SID History Added to Account | T1134.005 | 4765/4766。仅域控 |
| High | Sigma | Encoded PowerShell Command Line | T1027, T1059.001 | `-EncodedCommand` 及其合法短前缀 |
| High | Sigma | Suspicious Service Binary Path | T1543.003 | 服务二进制是解释器或位于用户可写/临时目录。正文写 Advanced |
| High | Sigma | UAC Bypass via Auto-Elevating LOLBin | T1548.002 | fodhelper、computerdefaults、sdclt、eventvwr、slui、wsreset 拉起 shell |
| High | Sigma | Unmanaged PowerShell via Automation DLL | T1059.001 | 非已知 PowerShell 宿主加载 System.Management.Automation.dll |
| High | Sigma | USN Journal Deletion via fsutil | T1070 | 删除 NTFS USN 变更日志 |
| High | Sigma | Volume Shadow Copy Deletion | T1490 | vssadmin 或 WMI 删卷影 |
| High | Sigma | WDigest Cleartext Credential Caching Enabled | T1003.001 | UseLogonCredential 设为非零 |
| High | Sigma | Windows CVE Exploitation Attempt Audited | T1068 | Audit-CVE 事件 1 |
| High | Sigma | Event Log Cleared via Command Line | T1070.001 | wevtutil cl，或命令行上的 Clear-EventLog。看不见脚本内部 |
| High | Sigma | WMI Event Subscription Persistence | T1546.003 | EventFilter、命令行/脚本消费者、或绑定 |
| High | Sigma | WMI Permanent Event Consumer Bound (5861) | T1546.003 | 5861，新的永久绑定。启动前的绑定不枚举 |
| High | YARA | Cobaltstrike Beacon | T1219 | PE 里的 beacon 命令标记、默认管道和 spawnto。加壳样本要开内存扫描 |
| High | YARA | Mimikatz Strings | T1003.001 | `module::command` 字符串，或命令加项目身份。不证明已经转储 |
| High | YARA | Msfvenom Meterpreter Stager | T1105 | PE 里的 metsrv/meterpreter 加通道或反射加载标记 |
| High | YARA | Sliver Implant | T1219 | PE 里的 sliverpb。加壳或 garble 不匹配 |

### Medium / Low / Informational

| 级别 | 引擎 | 规则 | ATT&CK | 在检测什么 |
|------|------|------|--------|------------|
| Medium | Sigma | AMSI Provider Registration Removed | T1562.001 | 删除 `HKLM\SOFTWARE\Microsoft\AMSI\Providers` 下的键或值 |
| Medium | Sigma | BITS Job Download via bitsadmin | T1105, T1197 | `/transfer` 或 `/addfile` 的源是 http(s)/ftp。没有远程源的作业管理不匹配 |
| Medium | Sigma | DNS Query to Tunnel Service | T1090, T1572 | 与 Linux 相同的隧道域名 |
| Medium | Sigma | File Dropped in Startup Folder | T1547.001 | 写入开始菜单启动文件夹 |
| Medium | Sigma | Local Account Created or Added to Administrators | T1098, T1136.001 | net.exe / net1.exe |
| Medium | Sigma | Member Added to Privileged Group | T1098, T1136.001 | 4732/4728/4756，按组 SID |
| Medium | Sigma | Defender Exclusion Added | T1562.001 | Operational 5007，排除路径/扩展名/进程/IP |
| Medium | Sigma | Mshta Remote or Inline Script | T1218.005 | 远程 HTA，或 javascript:/vbscript: |
| Medium | Sigma | Netsh Port-Proxy Tunnel | T1090.001 | `netsh interface portproxy` |
| Medium | Sigma | Outbound Connection from Script or LOLBin | T1218 | rundll32、mshta、regsvr32、certutil、wscript、cscript 向公网地址主动连接 |
| Medium | Sigma | PowerShell Engine Started as Version 2 | T1059.001, T1562.001 | 引擎事件 400，版本 2.0。不需要额外主机策略 |
| Medium | Sigma | Prefetch or Event Log File Deleted | T1070.001, T1070.004 | 删除 `.pf` 或 `.evtx`。排除 System 修剪 Prefetch 和事件日志服务轮转 |
| Medium | Sigma | Registry Run Key Persistence | T1547.001 | Run/RunOnce。正文写 Advanced |
| Medium | Sigma | Rundll32 Without Standard Arguments | T1218.011 | 命令行止于 rundll32 本身。Cobalt Strike spawnto |
| Medium | Sigma | Scheduled Task Creation via Schtasks | T1053.005 | schtasks 创建任务。正文写 Advanced |
| Medium | Sigma | Audit Policy Success or Failure Removed | T1562.002 | 4719，移除成功或失败审计 |
| Medium | Sigma | Winlogon Helper DLL or Shell | T1547.004 | Userinit、Shell、Notify、Taskman。默认 Shell/Userinit 排除 |
| Medium | Sigma | WMI Process Execution via WMIC | T1047 | `wmic process call create`。当前 Windows 11 默认不装 wmic |
| Low | Sigma | Certutil Download (Hunting) | T1105 | urlcache / 下载开关。预期吵 |
| Low | Sigma | File Timestamp Changed by Script Host | T1070.006 | 脚本宿主改可执行文件或脚本的创建时间。不能比较新旧时间 |
| Low | Sigma | Reconnaissance Command Burst (Hunting) | T1033, T1069.002, T1482 | 权限、组、域信任枚举。作者写明不适合当告警 |
| Low | Sigma | Renamed System Binary Execution | T1036.003 | OriginalFileName 与 Image 文件名不一致。故意放在 Low |
| Low | Sigma | Scheduled Task With Generic System-Looking Name | T1053.005 | 根目录下 Updater、WindowsUpdate、SystemCheck 一类名字。TaskContent 为空 |
| Low | YARA | XMRig Coinminer | T1496 | 至少两类标记。不证明未授权挖矿 |
| Info | Sigma | File Renamed to Ransomware-Style Extension | T1486 | 批量关联的基规则 |
| Info | Sigma | User Account Created | T1136.001, T1136.002 | 4720。单独出现是日常管理，也是上面那条关联的基事件 |

## 五、macOS 25 条

| 级别 | 引擎 | 规则 | ATT&CK | 在检测什么 |
|------|------|------|--------|------------|
| High | Sigma | Browser Credential Store on a Command Line | T1555.003 | 数据库或复制工具指向 Chrome/Firefox 登录库或扩展钱包。只看 argv |
| High | Sigma | Gatekeeper Globally Disabled via spctl | T1553.001, T1562.001 | `spctl --master-disable` 或 `--global-disable`。正文称为 Essential 分支 |
| High | Sigma | Keychain Credential Dump via security | T1555.001 | `security` 转储钥匙串或打印已存密码 |
| High | Sigma | Launch Plist Written by Shell or Script | T1543.001, T1543.004 | shell、脚本或 cp 写入 LaunchAgents/Daemons。正文写 Advanced，强于下面的通用写入 |
| High | Sigma | Local Account Hidden from Login Window | T1564.002 | `IsHidden 1`，或 Hide500Users / HiddenUsersList |
| High | Sigma | macOS Reverse Shell via /dev/tcp | T1059.004 | 与 Linux 同类。和「自带 bash 无 /dev/tcp」那条冲突，见第二节 |
| High | Sigma | osascript Hidden-Answer Password Prompt | T1056.002, T1059.002 | `display dialog` 隐藏应答。不表示用户输入了什么 |
| High | Sigma | Mass File Rename (macOS) | T1486 | 与 Linux/Windows 相同的 50 次/分钟关联 |
| Medium | Sigma | Account Added to Admin Group | T1098 | dseditgroup、dscl 或 sysadminctl -admin。正文写 Advanced |
| Medium | Sigma | DNS Query to Tunnel Service (macOS) | T1090, T1572 | 同名隧道服务 |
| Medium | Sigma | Launch Agent or Daemon Plist Written | T1543.001, T1543.004 | 任意写入启动项目录。关闭时上报。正文写 Advanced |
| Medium | Sigma | launchctl Load from User-Writable Path | T1543.001, T1543.004 | 从 /tmp、/var/tmp、/Users/Shared、/var/folders 加载或 bootstrap |
| Medium | Sigma | Local Account Created via Directory Services | T1136.001 | dscl -create 或 sysadminctl -addUser。正文写 Advanced，不表示提权 |
| Medium | Sigma | osascript Privileged Shell with Staging | T1059.002 | `do shell script ... with administrator privileges` 且带下载、chmod、xattr、base64 或临时路径 |
| Medium | Sigma | Outbound Network from Shell (macOS) | T1059.004 | 归因到 shell 的公网连接。1.7.0 起归因可靠。没有 Initiated |
| Medium | Sigma | Quarantine Attribute Removed via xattr | T1553.001 | `xattr -d com.apple.quarantine` 或 `xattr -c`。正文写 Advanced |
| Medium | Sigma | Shell Download-and-Execute Pipe Cradle | T1059.004, T1105 | curl/wget 管道进解释器。管道目标必须是整词 shell，`shasum` 不匹配。正文写 Advanced |
| Medium | Sigma | Shell History Destroyed in Place | T1070.003 | 同 Linux，主目标是 `.zsh_history` |
| Medium | Sigma | Shell History File Deleted | T1070.003 | 限定 `file_delete`。ESF 在关闭已写文件时发 Modify，所以不能用 `file_event` |
| Medium | Sigma | Shell History File Renamed Away | T1070.003 | 看 `SourceFilename` |
| Medium | Sigma | SSH authorized_keys Written (macOS) | T1098.004 | 文件关闭时的 Modify。正文写 Advanced |
| Medium | Sigma | TCC Privacy Database on a Command Line | T1005, T1548.006 | 工具指向 TCC.db。从 Essential/high 降到 Advanced |
| Medium | Sigma | Unsigned or Ad-Hoc Signed Binary from Staging | T1059.004, T1204.002 | 暂存目录执行，且不是 Apple 平台二进制、没有 Team ID。正文写 Advanced |
| Low | YARA | macOS Coinminer Strings | T1496 | Mach-O 上至少两类 XMRig 标记 |
| Info | Sigma | File Renamed to Ransomware-Style Extension (macOS) | T1486 | 批量关联的基规则 |

macOS 没有 High 或 Medium 的 YARA。网络和浏览器/TCC/钥匙串规则反复写「命令行证据，不是文件访问」。

## 六、和覆盖率文章怎么一起读

SigmaHQ 测量回答的是「公开语料有多少条有字段可匹配」。这 120 条是另一套，作者按自己的遥测写的，所以会出现 SigmaHQ 解锁数为 0 的技术（例如用命令行检测的内核模块、udev、ld.so.preload），也会出现必须主机策略才有事件的 Windows 规则（4697、4698、4103）。

加载这 120 条不等于 120 条都能响。Linux 主机上 Windows 注册表和 PowerShell 规则没有 logsource。Windows 上没开的审计子类，规则加载成功、事件数为 0。回放可以验证 Sigma 和内联 IOC，验证不了这 9 条 YARA。

## 七、一句话

策展库是 120 条、偏高置信的行为规则加少量 YARA，不是 SigmaHQ 的子集清单。Linux 31 条几乎都落在进程命令行、文件创建/删除/重命名和 UDP DNS 上；真正要小心的是规则说明里的通道差别（`file_delete` 对 `file_event`）、`/proc` 命令行竞赛，以及和博客不一致的 fexit/`User` 说法。
