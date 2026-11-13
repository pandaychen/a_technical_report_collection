# Rustinel 规则库 · Windows（64 条）

> 来源：https://rustinel.io/rules/
> 保存日期：2026-11-13
> 归类：`edr/rules`

Windows 共 64 条：Sigma 59 条，YARA 5 条。Critical 2、High 36、Medium 18、Low 6、Informational 2。

目录页原文：

> The official, curated library of open-source endpoint detections for Rustinel, **Sigma** rules, **YARA** rules and **IOC** sets for Windows, Linux and macOS, every one mapped to MITRE ATT&CK and ready to load into the engine.

页面标注：120 detections，71 ATT&CK techniques，8 curated packs，3 platforms。页脚为 v1.9.1、Apache 2.0。

本文件保存的是 [https://rustinel.io/rules/](https://rustinel.io/rules/) 目录页上该平台的全部条目，不是每条规则详情页里的 Sigma/YARA 源码。目录页没有单独的「使用场景」栏。每条分成三块：

- **页面原文**：目录页上的说明，不改写。
- **说明**：这段原文的中文。
- **使用场景**：只整理原文已经写明的攻击情形、命中条件、前置条件和缺口。原文没写的不补。

## 目录

1. [LSASS Memory Dump via comsvcs.dll MiniDump](#lsass-memory-dump-via-comsvcs-dll-minidump) · Sigma · 严重 · T1003.001
2. [LSASS Memory Dump via Procdump](#lsass-memory-dump-via-procdump) · Sigma · 严重 · T1003.001
3. [Account Created and Added to Privileged Group](#account-created-and-added-to-privileged-group) · Sigma · 高 · T1098 T1136.001
4. [Active Directory Database (NTDS.dit) Extraction via ntdsutil IFM](#active-directory-database-ntds-dit-extraction-via-ntdsutil-ifm) · Sigma · 高 · T1003.003
5. [AMSI Bypass Pattern in PowerShell ScriptBlock](#amsi-bypass-pattern-in-powershell-scriptblock) · Sigma · 高 · T1562.001
6. [Boot Recovery Tampering via bcdedit or wbadmin](#boot-recovery-tampering-via-bcdedit-or-wbadmin) · Sigma · 高 · T1490
7. [Cobaltstrike Beacon](#cobaltstrike-beacon) · YARA · 高 · T1219
8. [DSRM Administrator Password Set](#dsrm-administrator-password-set) · Sigma · 高 · T1098
9. [IFEO Debugger or SilentProcessExit Hijack](#ifeo-debugger-or-silentprocessexit-hijack) · Sigma · 高 · T1546.008 T1546.012
10. [Known Offensive PowerShell Cmdlet Invoked](#known-offensive-powershell-cmdlet-invoked) · Sigma · 高 · T1059.001
11. [Mass File Rename to Ransomware-Style Extension](#mass-file-rename-to-ransomware-style-extension) · Sigma · 高 · T1486
12. [Microsoft Defender Real-Time Protection Disabled](#microsoft-defender-real-time-protection-disabled) · Sigma · 高 · T1562.001
13. [Microsoft Defender Tampering via Registry](#microsoft-defender-tampering-via-registry) · Sigma · 高 · T1562.001
14. [Microsoft Defender Weakened via PowerShell Cmdlet](#microsoft-defender-weakened-via-powershell-cmdlet) · Sigma · 高 · T1562.001
15. [Mimikatz Strings](#mimikatz-strings) · YARA · 高 · T1003.001
16. [Msfvenom Meterpreter Stager](#msfvenom-meterpreter-stager) · YARA · 高 · T1105
17. [NTDS.dit Copied or Accessed with a File Tool](#ntds-dit-copied-or-accessed-with-a-file-tool) · Sigma · 高 · T1003.003
18. [Office Application Spawning a Command Shell](#office-application-spawning-a-command-shell) · Sigma · 高 · T1059 T1566.001
19. [PowerShell Download-and-Execute Cradle](#powershell-download-and-execute-cradle) · Sigma · 高 · T1059.001 T1105
20. [Registry Hive Dump via reg.exe save](#registry-hive-dump-via-reg-exe-save) · Sigma · 高 · T1003.002
21. [Regsvr32 Remote Scriptlet Execution (Squiblydoo)](#regsvr32-remote-scriptlet-execution-squiblydoo) · Sigma · 高 · T1218.010
22. [Scheduled Task Registered With Suspicious Action](#scheduled-task-registered-with-suspicious-action) · Sigma · 高 · T1053.005
23. [Security Event Log Cleared](#security-event-log-cleared) · Sigma · 高 · T1070.001
24. [Security Service Stop or Disable via sc or net](#security-service-stop-or-disable-via-sc-or-net) · Sigma · 高 · T1562.001
25. [Service Installed With Suspicious Binary Path (Security 4697)](#service-installed-with-suspicious-binary-path-security-4697) · Sigma · 高 · T1543.003 T1569.002
26. [SID History Added to Account](#sid-history-added-to-account) · Sigma · 高 · T1134.005
27. [Sliver Implant](#sliver-implant) · YARA · 高 · T1219
28. [Suspicious Encoded PowerShell Command Line](#suspicious-encoded-powershell-command-line) · Sigma · 高 · T1027 T1059.001
29. [Suspicious Service Binary Path](#suspicious-service-binary-path) · Sigma · 高 · T1543.003
30. [UAC Bypass via Auto-Elevating LOLBin](#uac-bypass-via-auto-elevating-lolbin) · Sigma · 高 · T1548.002
31. [Unmanaged PowerShell via Automation DLL in Foreign Host](#unmanaged-powershell-via-automation-dll-in-foreign-host) · Sigma · 高 · T1059.001
32. [USN Journal Deletion via fsutil](#usn-journal-deletion-via-fsutil) · Sigma · 高 · T1070
33. [Volume Shadow Copy Deletion](#volume-shadow-copy-deletion) · Sigma · 高 · T1490
34. [WDigest Cleartext Credential Caching Enabled](#wdigest-cleartext-credential-caching-enabled) · Sigma · 高 · T1003.001
35. [Windows CVE Exploitation Attempt Audited](#windows-cve-exploitation-attempt-audited) · Sigma · 高 · T1068
36. [Windows Event Log Cleared via Command Line](#windows-event-log-cleared-via-command-line) · Sigma · 高 · T1070.001
37. [WMI Event Subscription Persistence](#wmi-event-subscription-persistence) · Sigma · 高 · T1546.003
38. [WMI Permanent Event Consumer Bound (5861)](#wmi-permanent-event-consumer-bound-5861) · Sigma · 高 · T1546.003
39. [AMSI Provider Registration Removed](#amsi-provider-registration-removed) · Sigma · 中 · T1562.001
40. [BITS Job Download via bitsadmin](#bits-job-download-via-bitsadmin) · Sigma · 中 · T1105 T1197
41. [DNS Query to Tunnel Service](#dns-query-to-tunnel-service) · Sigma · 中 · T1090 T1572
42. [File Dropped in Startup Folder](#file-dropped-in-startup-folder) · Sigma · 中 · T1547.001
43. [Local Account Created or Added to Administrators](#local-account-created-or-added-to-administrators) · Sigma · 中 · T1098 T1136.001
44. [Member Added to Privileged Group](#member-added-to-privileged-group) · Sigma · 中 · T1098 T1136.001
45. [Microsoft Defender Exclusion Added](#microsoft-defender-exclusion-added) · Sigma · 中 · T1562.001
46. [Mshta Remote or Inline Script Execution](#mshta-remote-or-inline-script-execution) · Sigma · 中 · T1218.005
47. [Netsh Port-Proxy Tunnel Configuration](#netsh-port-proxy-tunnel-configuration) · Sigma · 中 · T1090.001
48. [Outbound Connection from Script or LOLBin Host](#outbound-connection-from-script-or-lolbin-host) · Sigma · 中 · T1218
49. [PowerShell Engine Started as Version 2 (Downgrade)](#powershell-engine-started-as-version-2-downgrade) · Sigma · 中 · T1059.001 T1562.001
50. [Prefetch or Event Log File Deleted](#prefetch-or-event-log-file-deleted) · Sigma · 中 · T1070.001 T1070.004
51. [Registry Run Key Persistence](#registry-run-key-persistence) · Sigma · 中 · T1547.001
52. [Rundll32 Execution Without Standard Arguments](#rundll32-execution-without-standard-arguments) · Sigma · 中 · T1218.011
53. [Scheduled Task Creation via Schtasks](#scheduled-task-creation-via-schtasks) · Sigma · 中 · T1053.005
54. [Windows Audit Policy Success or Failure Auditing Removed](#windows-audit-policy-success-or-failure-auditing-removed) · Sigma · 中 · T1562.002
55. [Winlogon Helper DLL or Shell Modification](#winlogon-helper-dll-or-shell-modification) · Sigma · 中 · T1547.004
56. [WMI Process Execution via WMIC](#wmi-process-execution-via-wmic) · Sigma · 中 · T1047
57. [Certutil Used to Download Remote Content (Hunting)](#certutil-used-to-download-remote-content-hunting) · Sigma · 低 · T1105
58. [File Timestamp Changed by Script Host](#file-timestamp-changed-by-script-host) · Sigma · 低 · T1070.006
59. [Reconnaissance Command Burst (Hunting)](#reconnaissance-command-burst-hunting) · Sigma · 低 · T1033 T1069.002 T1482
60. [Renamed System Binary Execution](#renamed-system-binary-execution) · Sigma · 低 · T1036.003
61. [Scheduled Task Registered With Generic System-Looking Name (Hunting)](#scheduled-task-registered-with-generic-system-looking-name-hunting) · Sigma · 低 · T1053.005
62. [XMRig Coinminer](#xmrig-coinminer) · YARA · 低 · T1496
63. [File Renamed to Ransomware-Style Extension](#file-renamed-to-ransomware-style-extension) · Sigma · 信息 · T1486
64. [User Account Created](#user-account-created) · Sigma · 信息 · T1136.001 T1136.002

## 1. LSASS Memory Dump via comsvcs.dll MiniDump

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Critical（严重） |
| 平台 | Windows |
| ATT&CK | T1003.001 |

### 页面原文

Detects rundll32 calling the MiniDump export of comsvcs.dll to dump the memory of a process (typically LSASS) for offline credential extraction. The rule requires rundll32, comsvcs.dll and the export call together, with the export directly after the DLL name. The export is matched by name and by ordinal (#24, including the zero-padded and negative-wraparound spellings), since calling it by ordinal is the standard way to dodge rules that key on the string MiniDump. This is a high-confidence, low-noise credential-access technique with virtually no legitimate use.

### 说明

检测 rundll32 调用 comsvcs.dll 的 MiniDump 导出，把一个进程（通常是 LSASS）的内存转储下来，供离线提取凭据。规则要求 rundll32、comsvcs.dll 和导出调用一起出现，而且导出紧跟在 DLL 名后面。导出按名字匹配，也按序号匹配（#24，包括补零和负向回绕的写法），因为按序号调用是躲开只匹配 MiniDump 字符串的规则的标准办法。这是高置信、低噪声的凭据访问技术，几乎没有合法用途。

### 使用场景

- 场景：用 comsvcs 把 LSASS 内存转出来离线提取凭据。
- 命中条件：rundll32、comsvcs.dll、导出三者同时出现，导出可以是名字或序号 #24（含补零和负向回绕）。
- 噪声：原文写几乎没有合法用途。

## 2. LSASS Memory Dump via Procdump

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Critical（严重） |
| 平台 | Windows |
| ATT&CK | T1003.001 |

### 页面原文

Detects Sysinternals Procdump being used to dump the memory of LSASS for offline credential extraction, including when the binary has been renamed. The rule requires all three parts together: Procdump identity (its original file name, which survives renaming, or its image name), LSASS as the dump target, and a dump-type flag (-ma, -mm, -mp, -mt, -mk, -mc, -md). Procdump is the most common real-world LSASS dump method because it is Microsoft-signed and allowlist-friendly.

### 说明

检测 Sysinternals Procdump 被用来转储 LSASS 内存，供离线提取凭据，包括二进制已经被改名的情况。三部分必须同时成立：Procdump 的身份（原始文件名，改名后仍然在，或者映像名）、转储目标是 LSASS、以及转储类型开关（`-ma`、`-mm`、`-mp`、`-mt`、`-mk`、`-mc`、`-md`）。Procdump 是现实中最常见的 LSASS 转储方法，因为它由 Microsoft 签名，容易过白名单。

### 使用场景

- 场景：用 Procdump 转储 LSASS，包括改名后的 Procdump。
- 命中条件：身份（OriginalFileName 或映像名）+ 目标 LSASS + 转储类型开关，三者都要有。
- 说明：它常见是因为 Microsoft 签名、容易被放进白名单。

## 3. Account Created and Added to Privileged Group

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1098 T1136.001 |

### 页面原文

Correlation: the same logon session creates a user account (Security 4720) and adds a member to a privileged group (the "Member Added to Privileged Group" rule) within ten minutes. Creating an account and immediately making it an administrator is a typical backdoor-account sequence, and much stronger than either event alone. Grouped by SubjectLogonId so unrelated administrators do not combine. Needs both audit subcategories: "User Account Management" and "Security Group Management".

### 说明

这是关联规则：同一次登录会话在十分钟内既创建了用户账号（安全事件 4720），又把成员加入特权组（「Member Added to Privileged Group」那条规则）。创建账号并立刻把它变成管理员，是典型的后门账号序列，比单独任何一个事件都强。按 `SubjectLogonId` 分组，这样互不相关的管理员不会被拼到一起。需要两个审计子类都打开：「User Account Management」和「Security Group Management」。

### 使用场景

- 场景：同一次登录里先建账号、再把它加进特权组，典型后门账号。
- 命中条件：十分钟内、同一个 `SubjectLogonId`，4720 和「加入特权组」都命中。
- 依赖：两个审计子类。无关管理员不会因为分组方式被并到一起。

## 4. Active Directory Database (NTDS.dit) Extraction via ntdsutil IFM

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1003.003 |

### 页面原文

Detects extraction of the Active Directory database through ntdsutil Install From Media (IFM): ntdsutil.exe asked to create a full, RODC or SYSVOL IFM set. On a domain controller this yields every domain credential and is a critical credential-access technique. Copying or opening ntds.dit with other tools is covered by the separate NTDS.dit file copy rule.

### 说明

检测通过 ntdsutil 的 Install From Media（IFM）提取 Active Directory 数据库：ntdsutil.exe 被要求创建完整、RODC 或 SYSVOL 的 IFM 集合。在域控制器上，这会得到域内全部凭据，是关键的凭据访问技术。用其他工具复制或打开 ntds.dit，由单独的 NTDS.dit 文件复制规则覆盖。

### 使用场景

- 场景：在域控制器上用 ntdsutil IFM 把域凭据整库带走。
- 命中条件：ntdsutil.exe 被要求创建 full、RODC 或 SYSVOL IFM。
- 不覆盖：esentutl、robocopy 等复制 ntds.dit 的路径，那是另一条规则。

## 5. AMSI Bypass Pattern in PowerShell ScriptBlock

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects PowerShell ScriptBlock content that combines an internal AMSI object or field with the operation used to tamper with it: setting amsiInitFailed or amsiContext through reflection, reflecting into AmsiUtils, or patching AmsiScanBuffer / AmsiOpenSession in memory. Almost every PowerShell offensive framework disables AMSI first, so catching the bypass catches the family rather than the sample. A bare mention of these names is not enough: defensive scripts, detection content and security documentation use the same tokens, so the rule requires the name together with a reflection or memory-write call. Requires PowerShell ScriptBlock logging (ps_script telemetry).

### 说明

检测 PowerShell 脚本块内容把内部 AMSI 对象或字段，和用来篡改它的操作放在一起：经反射设置 `amsiInitFailed` 或 `amsiContext`，反射进 AmsiUtils，或在内存里修补 `AmsiScanBuffer` / `AmsiOpenSession`。几乎每个 PowerShell 攻击框架都会先关掉 AMSI，所以抓住绕过就抓住了这一族，而不是某一个样本。仅仅提到这些名字不够：防御脚本、检测内容和安全文档也会用同样的记号，所以规则要求名字和一次反射或内存写入调用同时出现。需要 PowerShell 脚本块日志（`ps_script` 遥测）。

### 使用场景

- 场景：攻击框架在跑载荷之前先绕过 AMSI。
- 命中条件：AMSI 内部名字加上反射或内存写入，只出现名字不够。
- 依赖：脚本块日志（4104 / `ps_script`）。

## 6. Boot Recovery Tampering via bcdedit or wbadmin

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1490 |

### 页面原文

Detects disabling of Windows automatic boot recovery via bcdedit, or deletion of backup catalogs / system-state backups via wbadmin. These steps fire in virtually every human-operated ransomware chain, usually within seconds of the already-covered vssadmin shadow-copy deletion, and precede encryption.

### 说明

检测用 bcdedit 关掉 Windows 自动启动修复，或用 wbadmin 删除备份目录 / 系统状态备份。这些步骤几乎出现在每一次有人操作的勒索软件链里，通常紧跟在已经覆盖的 vssadmin 删除卷影之后数秒内，并且发生在加密之前。

### 使用场景

- 场景：勒索软件在加密前拆掉启动修复和备份目录。
- 命中条件：bcdedit 关闭自动修复，或 wbadmin 删除备份目录 / 系统状态备份。
- 关系：卷影删除是另一条规则，这条接在它后面。

## 7. Cobaltstrike Beacon

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1219 |

### 页面原文

Detects Cobalt Strike beacon stager and configuration artifacts in Windows PE images (beacon command markers, default named-pipe and spawnto strings). Caveat: on-disk beacons are usually packed, so a disk scan alone misses many samples; enable scanner.yara_memory_* memory scanning for full coverage.

### 说明

在 Windows PE 映像里检测 Cobalt Strike beacon 的 stager 和配置痕迹（beacon 命令标记、默认命名管道和 spawnto 字符串）。注意：磁盘上的 beacon 通常是加壳的，只扫磁盘会漏掉很多样本；要完整覆盖需要打开 `scanner.yara_memory_*` 内存扫描。

### 使用场景

- 场景：磁盘上的 Cobalt Strike beacon stager 或配置。
- 命中条件：YARA 看到命令标记、默认管道或 spawnto 字符串。
- 不覆盖：加壳后的磁盘样本。完整覆盖要另开内存扫描。

## 8. DSRM Administrator Password Set

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1098 |

### 页面原文

Detects Security event 4794, written when an attempt is made to set the Directory Services Restore Mode (DSRM) administrator password on a domain controller. Attackers set it (ntdsutil "set dsrm password" or mimikatz) to keep a backdoor local administrator on the DC that survives domain password resets. Any occurrence outside planned DC recovery preparation is suspicious. Requires the "User Account Management" audit subcategory.

### 说明

检测安全事件 4794。域控制器上有人试图设置目录服务还原模式（DSRM）管理员密码时会写这条事件。攻击者设置它（ntdsutil 的 “set dsrm password”，或 mimikatz），是为了在域控上留一个本地管理员后门，并且能熬过域密码重置。计划中的域控恢复准备之外，任何一次出现都可疑。需要审计子类「User Account Management」。

### 使用场景

- 场景：在域控上设置 DSRM 密码，留下不受域密码重置影响的本地管理员。
- 命中条件：安全事件 4794。
- 依赖：User Account Management 审计子类。计划内的恢复准备需要自行排除。

## 9. IFEO Debugger or SilentProcessExit Hijack

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1546.008 T1546.012 |

### 页面原文

Detects registry writes that attach a Debugger to an Image File Execution Options entry, set the IFEO GlobalFlag to 0x200 (enabling SilentProcessExit monitoring), or register a SilentProcessExit MonitorProcess. The sticky-keys / accessibility-feature variant of this yields a SYSTEM shell at the lock screen with no malware on disk and is still routinely found in incident response. Note: Rustinel sets TargetObject to the key path plus the value name (key\value) and Details to the written value data. Debugger and MonitorProcess are matched by exact value name; GlobalFlag only when set to DWORD 0x200, so unrelated gflags tuning does not match.

### 说明

检测这样的注册表写入：给 Image File Execution Options 项挂上 Debugger，把 IFEO 的 GlobalFlag 设成 0x200（打开 SilentProcessExit 监视），或登记 SilentProcessExit 的 MonitorProcess。粘滞键 / 辅助功能这一变体可以在锁屏上给出 SYSTEM shell，磁盘上没有恶意软件，事件响应里至今仍经常见到。Rustinel 把 `TargetObject` 设成键路径加值名（`key\value`），`Details` 是写入的值数据。Debugger 和 MonitorProcess 按值名精确匹配；GlobalFlag 只有被设成 DWORD 0x200 才匹配，所以无关的 gflags 调整不会命中。

### 使用场景

- 场景：IFEO 调试器或 SilentProcessExit，包括锁屏上的粘滞键 SYSTEM shell。
- 命中条件：Debugger 或 MonitorProcess 的值名精确匹配；GlobalFlag 必须是 DWORD 0x200。
- 字段：`TargetObject` 是键路径加值名，`Details` 是写入的数据。
- 不覆盖：其他 gflags 调整。

## 10. Known Offensive PowerShell Cmdlet Invoked

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1059.001 |

### 页面原文

Detects PowerShell Module Logging (4103) recording a command invocation of a well-known offensive-framework cmdlet: PowerSploit, Empire, Nishang or BloodHound/Inveigh collectors (Invoke-Mimikatz, Invoke-Kerberoast, Invoke-ReflectivePEInjection, Invoke-Shellcode, Invoke-TokenManipulation, Get-GPPPassword, Invoke-DCSync, Invoke-BloodHound, Invoke-Inveigh, Invoke-PSInject, Invoke-WMIExec, Invoke-SMBExec, Get-Keystrokes). Matching the command name works even when the payload is loaded in memory and never touches disk. Renamed functions evade it; it complements, not replaces, behavioural rules. Requires PowerShell Module Logging with `ModuleNames` set to `*`. Windows PowerShell 5.1 only.

### 说明

检测 PowerShell 模块日志（4103）记录到一次已知攻击框架 cmdlet 的调用。框架包括 PowerSploit、Empire、Nishang，以及 BloodHound/Inveigh 收集器：Invoke-Mimikatz、Invoke-Kerberoast、Invoke-ReflectivePEInjection、Invoke-Shellcode、Invoke-TokenManipulation、Get-GPPPassword、Invoke-DCSync、Invoke-BloodHound、Invoke-Inveigh、Invoke-PSInject、Invoke-WMIExec、Invoke-SMBExec、Get-Keystrokes。匹配命令名即使载荷只在内存里、从未落地也有效。改名的函数可以躲开它；它补充行为规则，不是替代。需要 PowerShell 模块日志，且 `ModuleNames` 设为 `*`。只有 Windows PowerShell 5.1。

### 使用场景

- 场景：内存中加载的 PowerSploit、Empire、Nishang、BloodHound/Inveigh cmdlet。
- 命中条件：4103 里出现上述命令名。
- 依赖：Module Logging，且 `ModuleNames=*`。只有 Windows PowerShell 5.1。
- 不覆盖：被改名的函数。不替代行为规则。

## 11. Mass File Rename to Ransomware-Style Extension

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1486 |

### 页面原文

Detects one process renaming at least 50 files to a ransomware-style extension within a minute, the signature of file-encrypting ransomware stamping its extension on victim files. A single rename or a handful (an encryption utility, a backup job) stays below the threshold. Correlates the matches of "File Renamed to Ransomware-Style Extension" per process ID. Raise or lower the threshold to tune; ransomware that renames to a random or unlisted extension is not seen.

### 说明

检测一个进程在一分钟内把至少 50 个文件重命名成勒索软件风格扩展名。这是加密型勒索软件给文件打扩展名的特征。一次或少量重命名（加密工具、备份作业）低于阈值。按进程 ID 关联「File Renamed to Ransomware-Style Extension」的命中。阈值可调。随机或名单外扩展名看不见。

### 使用场景

- 场景：勒索软件批量盖扩展名。
- 命中条件：同一进程、一分钟、至少 50 次。
- 依赖：和 Informational 基规则一起加载。
- 不覆盖：次数不够，或扩展名不在名单里。

## 12. Microsoft Defender Real-Time Protection Disabled

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects Microsoft Defender Operational event 5001, written when real-time protection is disabled. Attackers and malware switch it off (Set-MpPreference, registry, Group Policy) before running tools. The event is written however the protection was disabled, including by a user in the Windows Security app. Reads the `Microsoft-Windows-Windows Defender/Operational` channel; check it is enabled with `wevtutil gl "Microsoft-Windows-Windows Defender/Operational"`.

### 说明

检测 Microsoft Defender Operational 事件 5001，实时保护被关闭时写入。攻击者和恶意软件在跑工具之前把它关掉（Set-MpPreference、注册表、组策略）。不论用什么方式关掉，包括用户在 Windows 安全应用里关掉，都会写这条事件。读的是 `Microsoft-Windows-Windows Defender/Operational` 通道；用 `wevtutil gl "Microsoft-Windows-Windows Defender/Operational"` 确认它已启用。

### 使用场景

- 场景：跑工具前关掉 Defender 实时保护。用户在界面里手关也会写 5001。
- 命中条件：Defender Operational 5001。
- 依赖：该 Operational 通道已启用。

## 13. Microsoft Defender Tampering via Registry

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects registry writes that disable core Microsoft Defender protections such as anti-spyware, real-time monitoring and behavior monitoring by setting the matching Disable* value to 1. Commonly used to blind endpoint defenses prior to payload execution. Note: Rustinel sets TargetObject to the key path plus the value name (key\value) and Details to the written value data, so the rule matches the exact value name and requires DWORD 1. Writes that set the value back to 0 (re-enabling protection) do not match.

### 说明

检测用注册表写入关掉 Defender 的核心保护，例如反间谍、实时监视和行为监视，办法是把对应的 Disable* 值设为 1。常用于在载荷执行前把端点防御弄瞎。Rustinel 把 `TargetObject` 设成键路径加值名（`key\value`），`Details` 是写入的值数据，所以规则匹配精确的值名，并且要求 DWORD 1。把值写回 0（重新打开保护）不匹配。

### 使用场景

- 场景：写注册表关掉 Defender 的反间谍、实时或行为监视。
- 命中条件：对应 Disable* 值为 DWORD 1。`TargetObject` 是键加值名。
- 不覆盖：写回 0，也就是重新打开保护。

## 14. Microsoft Defender Weakened via PowerShell Cmdlet

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects PowerShell Module Logging (4103) showing Add-MpPreference or Set-MpPreference binding a Defender exclusion (ExclusionPath, ExclusionExtension, ExclusionProcess) or switching protection off (DisableRealtimeMonitoring, DisableIOAVProtection, DisableBehaviorMonitoring, DisableScriptScanning set to true). Attackers exclude their staging directory or disable scanning before dropping tools. The match is on the cmdlet parameter binding in `Payload`, so it holds on localized Windows and for every host (console, ISE, remoting, a script file). Requires PowerShell Module Logging with `ModuleNames` set to `*`; without it PowerShell never writes 4103. Windows PowerShell 5.1 only; `pwsh` is not collected.

### 说明

检测 PowerShell 模块日志（4103）里 Add-MpPreference 或 Set-MpPreference 绑定了 Defender 排除项（ExclusionPath、ExclusionExtension、ExclusionProcess），或把保护关掉（DisableRealtimeMonitoring、DisableIOAVProtection、DisableBehaviorMonitoring、DisableScriptScanning 设为 true）。攻击者在丢工具之前排除自己的暂存目录，或关掉扫描。匹配的是 `Payload` 里的 cmdlet 参数绑定，所以在本地化的 Windows 上成立，对每种宿主也成立（控制台、ISE、远程、脚本文件）。需要 PowerShell 模块日志，且 `ModuleNames` 设为 `*`；没有它，PowerShell 根本不写 4103。只有 Windows PowerShell 5.1；不采集 `pwsh`。

### 使用场景

- 场景：用 PowerShell 给 Defender 加排除，或关掉实时、IOAV、行为或脚本扫描。
- 命中条件：4103 的 `Payload` 里是上述参数绑定。本地化 Windows 上仍然成立。
- 依赖：Module Logging，`ModuleNames=*`。只有 5.1，没有 `pwsh`。

## 15. Mimikatz Strings

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1003.001 |

### 页面原文

Detects Mimikatz in Windows binaries via module::command strings, or a command string plus project identity. Static match only; it does not prove credentials were dumped.

### 说明

通过 `module::command` 字符串，或一条命令字符串加上项目身份，在 Windows 二进制里检测 Mimikatz。只做静态匹配；不证明凭据已经被转储。

### 使用场景

- 场景：磁盘上的 Mimikatz 二进制。
- 命中条件：YARA 看到模块命令字符串，或命令字符串加项目身份。
- 不覆盖：不证明已经执行过转储。

## 16. Msfvenom Meterpreter Stager

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1105 |

### 页面原文

Detects Metasploit / Meterpreter Windows stage markers in PE images: a payload-identity string (metsrv, meterpreter) together with a channel, stdapi or reflective-loader marker. Static match only; it shows a Meterpreter-style payload is on disk, not that it was run.

### 说明

在 PE 映像里检测 Metasploit / Meterpreter 的 Windows 阶段标记：一段载荷身份字符串（metsrv、meterpreter），加上通道、stdapi 或反射加载器标记。只做静态匹配。它表明磁盘上有 Meterpreter 风格载荷，不表明已经运行。

### 使用场景

- 场景：磁盘上的 Windows Meterpreter 阶段。
- 命中条件：身份字符串加上通道、stdapi 或反射加载标记。
- 不覆盖：不证明已经运行。

## 17. NTDS.dit Copied or Accessed with a File Tool

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1003.003 |

### 页面原文

Detects a file-copy or file-access tool referencing ntds.dit on its command line: esentutl.exe with the /y or /vss copy switches, or cmd.exe, powershell.exe, pwsh.exe, robocopy.exe or xcopy.exe with a copy verb. This is the shadow-copy and raw-copy route to the Active Directory database, used when ntdsutil IFM is monitored or unavailable. Plain mentions of ntds.dit (echo, documentation, searches) do not match. The ntdsutil IFM route is covered by its own rule.

### 说明

检测文件复制或文件访问工具在命令行上提到 ntds.dit：带 `/y` 或 `/vss` 复制开关的 esentutl.exe，或带复制动词的 cmd.exe、powershell.exe、pwsh.exe、robocopy.exe、xcopy.exe。这是在 ntdsutil IFM 被监视或不可用时，经卷影和原始复制拿走 Active Directory 数据库的路径。单纯提到 ntds.dit（echo、文档、搜索）不匹配。ntdsutil IFM 那条路由有自己的规则。

### 使用场景

- 场景：用 esentutl、robocopy、xcopy 或 shell 把 ntds.dit 复制走。
- 命中条件：esentutl 带 `/y` 或 `/vss`，或其他列出的工具带复制动词，并且命令行提到 ntds.dit。
- 不覆盖：echo、文档、搜索里单纯出现这个名字。IFM 是另一条规则。

## 18. Office Application Spawning a Command Shell

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1059 T1566.001 |

### 页面原文

Detects a Microsoft Office application spawning a command interpreter or scripting host. This parent/child relationship is a hallmark of malicious macro and phishing execution chains.

### 说明

检测 Microsoft Office 应用拉起命令解释器或脚本宿主。这种父子关系是恶意宏和钓鱼执行链的标志。

### 使用场景

- 场景：钓鱼文档或恶意宏从 Office 拉起 cmd、PowerShell 或脚本宿主。
- 命中条件：Office 进程派生出命令解释器或脚本宿主。

## 19. PowerShell Download-and-Execute Cradle

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1059.001 T1105 |

### 页面原文

Detects in-memory PowerShell download-and-execute cradles in script block logging: remote content fetched with Net.WebClient, Invoke-WebRequest (iwr), Invoke-RestMethod (irm) or BITS and then executed, either piped into Invoke-Expression (iex) or passed to it as a parenthesised expression. A core staging technique for fileless payload delivery. Mentioning the download and execution cmdlets is not enough: module manifests, help text and wrapper modules list those names without invoking them, so the rule requires the invocation syntax. Noisier in dev/admin environments where install one-liners (e.g. "iwr https://... | iex") are common, so placed in the Advanced tier. Requires PowerShell ScriptBlock logging (ps_script telemetry).

### 说明

在脚本块日志里检测内存中的 PowerShell 下载并执行摇篮：用 Net.WebClient、Invoke-WebRequest（iwr）、Invoke-RestMethod（irm）或 BITS 取回远程内容，然后执行，可以是管道进 Invoke-Expression（iex），也可以作为括号表达式传给它。这是无文件载荷投递的核心落地技术。只是提到下载和执行 cmdlet 不够：模块清单、帮助文本和包装模块会列出这些名字而不调用它们，所以规则要求调用语法。开发和运维环境里安装一行命令（例如 `iwr https://... | iex`）很常见，所以更吵，放在 Advanced 层。需要 PowerShell 脚本块日志（`ps_script` 遥测）。

### 使用场景

- 场景：无文件的下载并执行。合法的安装一行命令也会这样。
- 命中条件：下载 cmdlet 以调用语法接到 iex，只出现名字不够。
- 依赖：脚本块日志。层级是 Advanced。

## 20. Registry Hive Dump via reg.exe save

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1003.002 |

### 页面原文

Detects reg.exe being used to export the SAM, SYSTEM or SECURITY hives, which together allow offline extraction of local account password hashes and secrets. A high-confidence credential-access technique with no common legitimate use.

### 说明

检测 reg.exe 被用来导出 SAM、SYSTEM 或 SECURITY 配置单元。三者合在一起可以离线提取本地账号的口令哈希和机密。这是高置信的凭据访问技术，没有常见的合法用途。

### 使用场景

- 场景：导出 SAM/SYSTEM/SECURITY，离线解本地哈希。
- 命中条件：reg.exe 保存这三个配置单元之一。
- 噪声：原文写没有常见合法用途。

## 21. Regsvr32 Remote Scriptlet Execution (Squiblydoo)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1218.010 |

### 页面原文

Detects regsvr32.exe loading a remote or UNC-hosted scriptlet (scrobj) to proxy code execution and bypass application control. Known as the Squiblydoo technique; remote scriptlet registration has no common legitimate use.

### 说明

检测 regsvr32.exe 加载远程或 UNC 上的 scriptlet（scrobj），用来代理执行代码并绕过应用程序控制。这就是 Squiblydoo。远程 scriptlet 注册没有常见的合法用途。

### 使用场景

- 场景：Squiblydoo，用 regsvr32 加载远程 scriptlet 执行代码。
- 命中条件：regsvr32 加载远程或 UNC 上的 scrobj。
- 噪声：原文写没有常见合法用途。

## 22. Scheduled Task Registered With Suspicious Action

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1053.005 |

### 页面原文

Detects a scheduled task registered (Security 4698) or updated (4702) whose action runs a script host, command interpreter or LOLBin together with a suspicious payload indicator: an encoded PowerShell command, an inline script protocol, a remote URL or a user-writable path. The match is on the task definition XML itself, so it sees the action however the task was created (schtasks, PowerShell, COM or a remote RPC call). Requires the "Other Object Access Events" audit subcategory, which Windows leaves off by default: auditpol /set /subcategory:"Other Object Access Events" /success:enable.

### 说明

检测已注册（安全事件 4698）或已更新（4702）的计划任务，其动作运行脚本宿主、命令解释器或 LOLBin，并且带可疑载荷指标：编码过的 PowerShell 命令、内联脚本协议、远程 URL，或用户可写路径。匹配的是任务定义 XML 本身，所以不论任务是用 schtasks、PowerShell、COM 还是远程 RPC 创建的，都能看见动作。需要审计子类「Other Object Access Events」，Windows 默认关闭。打开方式：`auditpol /set /subcategory:"Other Object Access Events" /success:enable`。

### 使用场景

- 场景：新建或更新的计划任务，动作是脚本宿主或 LOLBin，并带编码命令、URL 或可写路径。
- 命中条件：4698 或 4702 的任务定义 XML。创建方式不限。
- 依赖：Other Object Access Events 默认关闭，要先打开审计。

## 23. Security Event Log Cleared

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1070.001 |

### 页面原文

Detects Security event 1102, written when the Security event log is cleared. Adversaries clear the log to destroy evidence. Unlike the command-line rule, this fires however the log was cleared (wevtutil, PowerShell, the Event Viewer GUI or an API call). 1102 is written regardless of audit policy, so it needs no extra configuration. The Subject* fields identify who cleared it.

### 说明

检测安全事件 1102，安全事件日志被清除时写入。攻击者清日志是为了毁掉证据。和命令行那条不同，不论用什么方式清除都会响：wevtutil、PowerShell、事件查看器界面或 API。1102 与审计策略无关，总会写，不需要额外配置。`Subject*` 字段指出是谁清的。

### 使用场景

- 场景：有人清除安全日志，不论是命令行、界面还是 API。
- 命中条件：事件 1102。不依赖审计策略。
- 字段：`Subject*` 指出执行者。命令行上看不见的清除，这条仍然能看见。

## 24. Security Service Stop or Disable via sc or net

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects use of sc.exe or net.exe to stop, disable or delete a security service (Microsoft Defender, Defender for Endpoint, the Windows Security Center, Sysmon, or a common third-party EDR). This precedes payload deployment in most ransomware playbooks and covers the service-control route the Defender registry rule does not see. The service list is the intended tuning surface.

### 说明

检测用 sc.exe 或 net.exe 停止、禁用或删除安全服务，包括 Microsoft Defender、Defender for Endpoint、Windows 安全中心、Sysmon，或常见的第三方 EDR。大多数勒索软件手册里，这发生在投放载荷之前，并且覆盖 Defender 注册表规则看不见的那条「服务控制」路径。服务列表就是预定的调优面。

### 使用场景

- 场景：勒索软件投放前用 sc 或 net 停掉 Defender、Sysmon 或第三方 EDR。
- 命中条件：sc.exe 或 net.exe 停止、禁用或删除名单内服务。
- 调优：服务名单本身就是要改的地方。注册表那条看不见这条路径。

## 25. Service Installed With Suspicious Binary Path (Security 4697)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1543.003 T1569.002 |

### 页面原文

Detects Security event 4697 (a service was installed) whose binary path runs a script host or interpreter, uses %COMSPEC%, or points into a user-writable directory. This is the Security-log view of the service-install technique used by PsExec-style tools and malware loaders, and fires even when the System log 7045 event is unavailable. Requires the "Security System Extension" audit subcategory, which Windows leaves off by default: auditpol /set /subcategory:"Security System Extension" /success:enable.

### 说明

检测安全事件 4697（服务已安装），其二进制路径运行脚本宿主或解释器，使用 `%COMSPEC%`，或指向用户可写目录。这是服务安装技术在安全日志里的视图，PsExec 一类工具和恶意软件加载器会用，即使系统日志的 7045 事件不可用也会响。需要审计子类「Security System Extension」，Windows 默认关闭。打开方式：`auditpol /set /subcategory:"Security System Extension" /success:enable`。

### 使用场景

- 场景：PsExec 式横向移动或加载器，安装一个二进制可疑的服务。
- 命中条件：4697，路径是脚本宿主、解释器、`%COMSPEC%` 或用户可写目录。
- 依赖：Security System Extension 默认关闭。系统日志 7045 没有时，这条仍然能响。

## 26. SID History Added to Account

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1134.005 |

### 页面原文

Detects Security events 4765 (SID History added to an account) and 4766 (an attempt to add SID History failed). SID History injection grants an account the privileges of another identity and is used for domain privilege escalation and persistence (mimikatz sid::patch, golden-ticket variants). Outside a domain migration, either event is a strong signal. Domain controllers only; requires the "User Account Management" audit subcategory.

### 说明

检测安全事件 4765（SID History 被加到账号）和 4766（尝试添加 SID History 失败）。注入 SID History 会把另一个身份的特权授给这个账号，用于域提权和持久化（mimikatz `sid::patch`、金票变体）。域迁移之外，两者都是强信号。只在域控制器上；需要审计子类「User Account Management」。

### 使用场景

- 场景：域内 SID History 注入，用于提权或持久化。
- 命中条件：4765 或 4766。只在域控制器上。
- 依赖：User Account Management。域迁移期间的合法添加需要自行排除。

## 27. Sliver Implant

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1219 |

### 页面原文

Detects Sliver C2 implant artifacts (sliverpb protobuf package, RPC and transport markers) in Windows PE images. Requires a package marker plus an RPC/message marker. Static match only: packed or garble-obfuscated Go implants will not match.

### 说明

在 Windows PE 映像里检测 Sliver C2 植入体痕迹（sliverpb protobuf 包、RPC 和传输标记）。需要包标记再加一个 RPC 或消息标记。只做静态匹配：加壳或用 garble 混淆的 Go 植入体不会匹配。

### 使用场景

- 场景：磁盘上未加壳的 Sliver PE。
- 命中条件：包标记加上 RPC/消息标记。
- 不覆盖：加壳或 garble。不证明已经运行。

## 28. Suspicious Encoded PowerShell Command Line

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1027 T1059.001 |

### 页面原文

Detects PowerShell started with an encoded command (-EncodedCommand), a common technique used to obfuscate malicious payloads delivered through scripts, macros, or living-off-the-land execution. The flag is matched as a whole argument for every spelling PowerShell accepts (-e, -ec, and any prefix of -EncodedCommand from -en up), so longer parameters such as -Encoding or -EncodedArguments do not match.

### 说明

检测 PowerShell 以编码命令（`-EncodedCommand`）启动。这是经脚本、宏或就地取材执行来混淆恶意载荷的常见手法。这个开关按完整参数匹配 PowerShell 接受的每一种拼法（`-e`、`-ec`，以及从 `-en` 起的 `-EncodedCommand` 任意前缀），所以更长的参数如 `-Encoding` 或 `-EncodedArguments` 不会匹配。

### 使用场景

- 场景：用编码命令隐藏 PowerShell 载荷。
- 命中条件：`-e`、`-ec`，或 `-en` 起到 `-EncodedCommand` 的前缀，并且是完整参数。
- 不覆盖：`-Encoding`、`-EncodedArguments`。

## 29. Suspicious Service Binary Path

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1543.003 |

### 页面原文

Detects creation of a Windows service whose binary is a command interpreter or resides in a user-writable / temporary location. Associated with PsExec-style lateral movement and service-based persistence. Some legitimate management agents install services from ProgramData, so placed in the Advanced tier.

### 说明

检测创建 Windows 服务，其二进制是命令解释器，或位于用户可写 / 临时位置。与 PsExec 式横向移动和基于服务的持久化有关。有些合法管理 agent 会从 ProgramData 安装服务，所以放在 Advanced 层。

### 使用场景

- 场景：服务二进制是解释器，或落在用户可写、临时目录。
- 命中条件：创建这种服务。
- 层级：Advanced。从 ProgramData 安装的合法管理 agent 会碰到。

## 30. UAC Bypass via Auto-Elevating LOLBin

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1548.002 |

### 页面原文

Detects a known auto-elevating Windows binary (fodhelper, computerdefaults, sdclt, eventvwr, slui, wsreset) spawning a command interpreter or scripting host. These binaries are abused for UAC bypass by hijacking the registry keys they reference, resulting in an elevated child shell.

### 说明

检测已知会自动提升的 Windows 二进制拉起命令解释器或脚本宿主。这些二进制是 fodhelper、computerdefaults、sdclt、eventvwr、slui、wsreset。它们被滥用来绕过 UAC：劫持它们会去读的注册表键，从而得到一个已提升的子 shell。

### 使用场景

- 场景：劫持 fodhelper 一类自动提升程序的注册表，拉起已提升的 shell。
- 命中条件：上述二进制派生出命令解释器或脚本宿主。

## 31. Unmanaged PowerShell via Automation DLL in Foreign Host

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1059.001 |

### 页面原文

Detects System.Management.Automation.dll being loaded by a process other than a known PowerShell host. Cobalt Strike powerpick, Empire psinject and most modern loaders run PowerShell without powershell.exe precisely to evade command-line rules; this catches the runtime instead of the command line. The host allowlist is the intended tuning surface.

### 说明

检测 System.Management.Automation.dll 被一个不是已知 PowerShell 宿主的进程加载。Cobalt Strike 的 powerpick、Empire 的 psinject，以及大多数现代加载器，故意不出现 powershell.exe，就是为了躲开命令行规则；这条抓的是运行时，不是命令行。宿主白名单就是预定的调优面。

### 使用场景

- 场景：不用 powershell.exe 的 PowerShell（powerpick、psinject 一类）。
- 命中条件：非已知宿主加载 System.Management.Automation.dll。
- 调优：宿主白名单。

## 32. USN Journal Deletion via fsutil

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1070 |

### 页面原文

Detects deletion of the NTFS USN change journal via fsutil, an anti-forensics step common to ransomware (LockBit and others) and hands-on-keyboard intrusions that removes a record of recent file-system activity.

### 说明

检测用 fsutil 删除 NTFS USN 变更日志。这是反取证步骤，勒索软件（LockBit 等）和键盘上的入侵常用，用来去掉近期文件系统活动的记录。

### 使用场景

- 场景：删掉 USN 日志，抹去近期文件活动记录。
- 命中条件：fsutil 删除 USN journal。

## 33. Volume Shadow Copy Deletion

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1490 |

### 页面原文

Detects deletion of volume shadow copies via vssadmin or WMI. This is a common anti-recovery step performed by ransomware immediately before or during encryption. Boot recovery and backup-catalog tampering through bcdedit or wbadmin is covered by the dedicated recovery-tampering rule.

### 说明

检测用 vssadmin 或 WMI 删除卷影副本。这是勒索软件在加密当时或加密之前常见的反恢复步骤。用 bcdedit 或 wbadmin 篡改启动修复和备份目录，由专门的恢复篡改规则覆盖。

### 使用场景

- 场景：勒索软件删除卷影，阻止恢复。
- 命中条件：vssadmin 或 WMI 删除卷影。
- 不覆盖：bcdedit / wbadmin 那条恢复篡改是另一条规则。

## 34. WDigest Cleartext Credential Caching Enabled

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1003.001 |

### 页面原文

Detects the WDigest UseLogonCredential value being set to a non-zero value, which forces LSASS to cache plaintext credentials in memory for later harvesting. A common credential-access preparation step. Note: Rustinel sets TargetObject to the key path plus the value name (key\value) and Details to the written value data, so the rule matches the exact value path and ignores writes that set it back to 0 (the secure default).

### 说明

检测 WDigest 的 UseLogonCredential 被设成非零值。这会迫使 LSASS 在内存里缓存明文凭据，供以后收割。这是常见的凭据访问准备步骤。Rustinel 把 `TargetObject` 设成键路径加值名（`key\value`），`Details` 是写入的值数据，所以规则匹配精确的值路径，并忽略写回 0 的情况（那是安全默认值）。

### 使用场景

- 场景：打开 WDigest 明文缓存，为后续从 LSASS 收割做准备。
- 命中条件：UseLogonCredential 为非零。`TargetObject` 是键加值名。
- 不覆盖：写回 0。

## 35. Windows CVE Exploitation Attempt Audited

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1068 |

### 页面原文

Detects an Application log event from the `Microsoft-Windows-Audit-CVE` provider (event 1). Windows writes it when it detects an attempt to exploit a specific, already-patched vulnerability (for example CVE-2020-0601 certificate spoofing), with the CVE identifier in `Data`. The provider only logs real exploit attempts, so any event is worth investigating. Requires the patch that introduced the audit for the CVE to be installed.

### 说明

检测来自 `Microsoft-Windows-Audit-CVE` 提供程序的应用程序日志事件（事件 1）。Windows 在发现有人试图利用一个具体的、已经打过补丁的漏洞时写入它（例如 CVE-2020-0601 证书欺骗），CVE 编号在 `Data` 里。这个提供程序只记录真实的利用尝试，所以任何一条都值得调查。需要已经安装引入该 CVE 审计的补丁。

### 使用场景

- 场景：系统发现有人尝试利用一个已经修补的 CVE。
- 命中条件：Audit-CVE 事件 1，CVE 编号在 `Data`。
- 依赖：对应补丁已经安装，否则这条审计不存在。

## 36. Windows Event Log Cleared via Command Line

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1070.001 |

### 页面原文

Detects clearing of Windows event logs from a process command line: wevtutil.exe with the cl / clear-log verb, or powershell.exe / pwsh.exe invoked with Clear-EventLog or the ClearEventLog method on its command line. Adversaries clear logs to destroy evidence and hinder incident response. This is process-creation telemetry only; clearing performed from inside a script file or an already running PowerShell session is not visible here and needs ScriptBlock logging.

### 说明

检测从进程命令行清除 Windows 事件日志：wevtutil.exe 带 `cl` / `clear-log` 动词，或 powershell.exe / pwsh.exe 的命令行上调用了 Clear-EventLog 或 ClearEventLog 方法。攻击者清日志是为了毁掉证据、妨碍响应。这只是进程创建遥测；从脚本文件内部，或从已经在跑的 PowerShell 会话里清除，这里看不见，需要脚本块日志。

### 使用场景

- 场景：命令行上清事件日志。
- 命中条件：进程创建时的 wevtutil cl / clear-log，或命令行上的 Clear-EventLog。
- 不覆盖：脚本文件内部，或已经在跑的 PowerShell 会话。那些需要 4104。1102 那条能看见不出现在命令行上的清除。

## 37. WMI Event Subscription Persistence

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1546.003 |

### 页面原文

Detects creation of a WMI event subscription - an __EventFilter, a CommandLineEventConsumer / ActiveScriptEventConsumer, or the __FilterToConsumerBinding that ties them together. This is a classic fileless persistence mechanism that survives reboot and is invisible to file- and registry-focused rules. Note: Rustinel surfaces the WMI operation and touched class in the Operation field, so the rule keys on the persistence-related consumer/filter classes there rather than on a specific EventType shape.

### 说明

检测创建 WMI 事件订阅：一个 `__EventFilter`，一个 CommandLineEventConsumer / ActiveScriptEventConsumer，或把它们绑在一起的 `__FilterToConsumerBinding`。这是经典的无文件持久化，能熬过重启，文件规则和注册表规则看不见它。Rustinel 在 Operation 字段里给出 WMI 操作和被碰到的类，所以规则按那里的持久化相关消费者/过滤器类来匹配，而不是按某种特定的 EventType 形状。

### 使用场景

- 场景：无文件的 WMI 永久订阅，重启后仍在。
- 命中条件：Operation 字段里出现过滤器、命令行/脚本消费者或绑定类。
- 不覆盖：文件和注册表规则看不见这条路径。

## 38. WMI Permanent Event Consumer Bound (5861)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Windows |
| ATT&CK | T1546.003 |

### 页面原文

Detects WMI-Activity Operational event 5861, which reports a new permanent filter-to-consumer binding, where the consumer is a CommandLineEventConsumer or ActiveScriptEventConsumer. Those consumers run a command or script whenever the filter fires and are a stealthy, fileless persistence mechanism. This is the Operational-log view of the binding, complementing the subscription rule that watches WMI operations. The sensor sees new bindings only; bindings that existed before it started are not enumerated.

### 说明

检测 WMI-Activity Operational 事件 5861。它报告一条新的永久过滤器到消费者的绑定，且消费者是 CommandLineEventConsumer 或 ActiveScriptEventConsumer。这些消费者在过滤器触发时运行命令或脚本，是隐蔽的无文件持久化。这是绑定在 Operational 日志里的视图，互补于监视 WMI 操作的那条订阅规则。传感器只看见新绑定；它启动之前已经存在的绑定不会被枚举。

### 使用场景

- 场景：新建一条会跑命令或脚本的 WMI 永久绑定。
- 命中条件：WMI-Activity Operational 5861，消费者是上述两类。
- 不覆盖：传感器启动前已经存在的绑定。

## 39. AMSI Provider Registration Removed

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects deletion of a registry key or value under HKLM\SOFTWARE\Microsoft\AMSI\Providers. Each subkey is a CLSID that registers an Antimalware Scan Interface provider (Microsoft Defender or a third-party AV); removing it makes the host stop sending script and memory content to that engine, so later PowerShell, VBScript or .NET payloads go unscanned. The removal only takes effect for processes started afterwards, which is why attackers do it early. Rustinel reports the removal on the registry_delete channel with TargetObject set to the deleted key path (or key path plus value name for a value).

### 说明

检测删除 `HKLM\SOFTWARE\Microsoft\AMSI\Providers` 下的注册表键或值。每个子键是一个 CLSID，登记一个反恶意软件扫描接口提供程序（Microsoft Defender 或第三方 AV）；删掉它，主机会停止把脚本和内存内容送给那个引擎，之后的 PowerShell、VBScript 或 .NET 载荷就不再被扫描。删除只对之后启动的进程生效，所以攻击者会早做。Rustinel 在 `registry_delete` 通道上报告这次删除，`TargetObject` 是被删的键路径（如果删的是值，则是键路径加值名）。

### 使用场景

- 场景：摘掉 AMSI 提供程序，让后续脚本和内存不再被扫描。
- 命中条件：`registry_delete` 删除该路径下的键或值。
- 效果：只影响删除之后启动的进程。

## 40. BITS Job Download via bitsadmin

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1105 T1197 |

### 页面原文

Detects bitsadmin.exe starting a direct transfer (/transfer) or adding a file (/addfile) whose source is a remote http, https or ftp URL. BITS is a long-lived ingress-tool-transfer LOLBin that survives reboots and runs outside the requesting process; pairs with the certutil hunting rule to cover the two most common download LOLBins. Job management without a remote source (/create, /list, /resume, /complete, /cancel) does not match.

### 说明

检测 bitsadmin.exe 开始一次直接传输（`/transfer`），或添加一个文件（`/addfile`），且源是远程的 http、https 或 ftp URL。BITS 是寿命很长的入口工具传输 LOLBin，能熬过重启，并且跑在请求进程之外；它和 certutil 狩猎规则配对，覆盖两种最常见的下载 LOLBin。没有远程源的作业管理（`/create`、`/list`、`/resume`、`/complete`、`/cancel`）不匹配。

### 使用场景

- 场景：用 bitsadmin 从 http(s)/ftp 拉文件，传输能跨重启、且不在请求进程里。
- 命中条件：`/transfer` 或 `/addfile`，并且源是远程 URL。
- 不覆盖：只有作业管理、没有远程源。

## 41. DNS Query to Tunnel Service

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1090 T1572 |

### 页面原文

Detects a DNS lookup for a public tunnelling or reverse-proxy service (ngrok, Cloudflare quick tunnels, serveo, localtunnel, pinggy, bore). These services publish an internal host or a reverse shell under a throwaway public name and are a common way to expose C2, exfiltrate data or reach a foothold through a firewall. The query shows the name was resolved, not that traffic followed; developers legitimately use these services, so scope the rule to hosts where that is not expected.

### 说明

检测对公共隧道或反向代理服务的 DNS 查询，包括 ngrok、Cloudflare quick tunnel、serveo、localtunnel、pinggy、bore。这些服务用一次性公共名字公布内部主机或反弹 shell，常用来暴露 C2、外传数据，或穿过防火墙碰到据点。查询只说明名字被解析，不说明随后有流量。开发者会合法使用，应限定在不该出现它们的主机上。

### 使用场景

- 场景：用公共隧道域名暴露 C2、外传或内网主机。
- 命中条件：DNS 查询打到上述名字。
- 不覆盖：不证明随后有流量。开发机上要收窄。

## 42. File Dropped in Startup Folder

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1547.001 |

### 页面原文

Detects a file being written into a Start Menu Startup folder, the file-based half of autorun persistence (the registry Run-key half is covered separately). This accounts for roughly half of commodity-malware persistence.

### 说明

检测文件被写进「开始」菜单的启动文件夹。这是自启动持久化里基于文件的那一半（注册表 Run 键那一半另有规则）。大约一半的大众恶意软件持久化走这里。

### 使用场景

- 场景：把文件丢进启动文件夹，用户登录时自动运行。
- 命中条件：写入 Start Menu Startup 文件夹。
- 关系：注册表 Run 键是另一条。

## 43. Local Account Created or Added to Administrators

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1098 T1136.001 |

### 页面原文

Detects creation of a local account or addition of an account to a privileged local group via net.exe / net1.exe. Used by adversaries to establish persistence and escalate access.

### 说明

检测经 net.exe / net1.exe 创建本地账号，或把账号加进特权本地组。攻击者用来建立持久化并提升访问。

### 使用场景

- 场景：用 net 建本地账号，或把它加进管理员组。
- 命中条件：net.exe 或 net1.exe 的对应命令行。

## 44. Member Added to Privileged Group

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1098 T1136.001 |

### 页面原文

Detects a member added to a privileged group in the Security log: the local Administrators group (4732, group SID S-1-5-32-544) or the Domain Admins, Schema Admins or Enterprise Admins groups (4728 or 4756, group SID ending in -512, -518 or -519). Adding an account to an administrative group is a common privilege-escalation and persistence step. The match is on the group SID, so it holds on localized Windows. Requires the "Security Group Management" audit subcategory (on by default for success).

### 说明

检测安全日志里有成员被加进特权组：本地 Administrators（4732，组 SID `S-1-5-32-544`），或 Domain Admins、Schema Admins、Enterprise Admins（4728 或 4756，组 SID 以 `-512`、`-518` 或 `-519` 结尾）。把账号加进管理组是常见的提权和持久化步骤。匹配的是组 SID，所以在本地化的 Windows 上仍然成立。需要审计子类「Security Group Management」（成功审计默认打开）。

### 使用场景

- 场景：把成员加进本地管理员或域/架构/企业管理员。
- 命中条件：4732、4728 或 4756，并且组 SID 对得上。本地化系统上靠 SID，不靠组名。
- 依赖：Security Group Management，成功审计默认开。

## 45. Microsoft Defender Exclusion Added

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1562.001 |

### 页面原文

Detects Microsoft Defender Operational event 5007 where a scan exclusion was added or changed: the new value is under the `Exclusions\\Paths`, `Extensions`, `Processes` or `IpAddresses` configuration key. Attackers add an exclusion for their staging directory or tool so it is never scanned. Fires however the exclusion was written (Add-MpPreference, registry, Group Policy, WMI). Requires the Defender Operational channel to be enabled.

### 说明

检测 Microsoft Defender Operational 事件 5007，扫描排除项被添加或更改：新值位于 `Exclusions\Paths`、`Extensions`、`Processes` 或 `IpAddresses` 配置键下。攻击者给自己的暂存目录或工具加排除，使它永远不被扫描。不论排除是怎么写进去的都会响（Add-MpPreference、注册表、组策略、WMI）。需要 Defender Operational 通道已启用。

### 使用场景

- 场景：给暂存目录或工具加 Defender 排除。
- 命中条件：Operational 5007，新值在上述 Exclusions 键下。写入方式不限。
- 依赖：Operational 通道已启用。

## 46. Mshta Remote or Inline Script Execution

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1218.005 |

### 页面原文

Detects mshta.exe executing remote HTA content or inline script protocols (javascript:/vbscript:), a living-off-the-land proxy-execution technique.

### 说明

检测 mshta.exe 执行远程 HTA 内容，或内联脚本协议（`javascript:` / `vbscript:`）。这是就地取材的代理执行技术。

### 使用场景

- 场景：用 mshta 跑远程 HTA 或内联脚本。
- 命中条件：mshta.exe 的命令行是远程 HTA，或 javascript: / vbscript:。

## 47. Netsh Port-Proxy Tunnel Configuration

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1090.001 |

### 页面原文

Detects configuration of a netsh interface portproxy rule, a built-in port-forwarding / pivot mechanism used for lateral movement and to expose internal services. Documented against domain controllers in numerous intrusions, including Volt Typhoon-style living-off-the-land tradecraft.

### 说明

检测配置 netsh interface portproxy 规则。这是内建的端口转发 / 跳板机制，用于横向移动，以及把内部服务暴露出去。大量入侵在域控制器上记录过它，包括 Volt Typhoon 风格的就地取材手法。

### 使用场景

- 场景：用 netsh portproxy 做端口转发或跳板，包括在域控上。
- 命中条件：配置 netsh interface portproxy 规则。

## 48. Outbound Connection from Script or LOLBin Host

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1218 |

### 页面原文

Detects an outbound connection initiated by a scripting or LOLBin host (rundll32, mshta, regsvr32, certutil, wscript, cscript) to a public address. This behavioral net catches network use by these binaries regardless of command line, complementing the process-creation rules for the same tools and defeating command-line obfuscation. Requires Initiated=true so inbound connections cannot match. The event proves only that the process opened a connection; it does not prove the protocol, a successful connect, any data transfer, or command and control (Windows reports connection attempts from the kernel network provider, including ones that later fail). The event has no parent or command line, so lineage context is unavailable. Add internal proxy ranges to the non-public filter as needed.

### 说明

检测由脚本或 LOLBin 宿主发起的、通向公网地址的出站连接。宿主包括 rundll32、mshta、regsvr32、certutil、wscript、cscript。这张行为网抓住这些二进制的网络使用，不管命令行长什么样，补充同一批工具的进程创建规则，并击败命令行混淆。要求 `Initiated=true`，这样入站连接不能匹配。事件只证明进程打开了连接；不证明协议、连接成功、有任何数据传输，或是 C2。Windows 从内核网络提供程序报告连接尝试，包括后来失败的那些。事件没有父进程，也没有命令行，所以没有世系上下文。需要时把内部代理网段加进非公网过滤。

### 使用场景

- 场景：rundll32、mshta、regsvr32、certutil、wscript、cscript 自己去连公网，用来对付命令行被混淆的情况。
- 命中条件：这些进程发起连接，`Initiated=true`，目的地是公网。
- 不覆盖：不证明协议、成功、传输或 C2。事件上没有父进程和命令行。失败的尝试也会出现。

## 49. PowerShell Engine Started as Version 2 (Downgrade)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1059.001 T1562.001 |

### 页面原文

Detects the classic PowerShell engine starting (event 400) as version 2.0. PowerShell 2.0 has no AMSI, Script Block Logging or Constrained Language Mode, so attackers run `powershell -Version 2` to bypass them. Version 2 should not start on a modern host; enable it only for legacy tooling. Requires no extra host policy. Event 400 is also written when version 2 starts through a host that hosts the 2.0 runtime.

### 说明

检测经典 PowerShell 引擎以版本 2.0 启动（事件 400）。PowerShell 2.0 没有 AMSI、脚本块日志和约束语言模式，所以攻击者跑 `powershell -Version 2` 来绕过它们。现代主机上版本 2 不该启动；只为遗留工具才启用它。不需要额外的主机策略。当版本 2 经一个托管 2.0 运行时的宿主启动时，也会写事件 400。

### 使用场景

- 场景：把 PowerShell 降到 2.0，绕过 AMSI、脚本块日志和约束语言。
- 命中条件：引擎事件 400，版本 2.0。不需要额外策略。
- 说明：现代主机上版本 2 本身就不该出现。

## 50. Prefetch or Event Log File Deleted

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1070.001 T1070.004 |

### 页面原文

Detects deletion of a Windows Prefetch file (.pf under C:\Windows\Prefetch) or of an event log file (.evtx under System32\winevt\Logs). Prefetch records which programs ran and when, and the .evtx files hold the audit trail, so removing either is a file-based form of indicator removal that leaves no event-log-cleared event. The operating system trims old Prefetch files itself from the System process and the Event Log service rotates archives; both are excluded so a user-mode process performing the delete stands out.

### 说明

检测删除 Windows Prefetch 文件（`C:\Windows\Prefetch` 下的 `.pf`），或删除事件日志文件（`System32\winevt\Logs` 下的 `.evtx`）。Prefetch 记录哪些程序在何时运行过，`.evtx` 保存审计轨迹，所以删掉任一个都是基于文件的痕迹清除，并且不会留下「事件日志已清除」那条事件。操作系统自己会从 System 进程修剪旧的 Prefetch，事件日志服务会轮转归档；两者都被排除，这样执行删除的用户态进程才会显出来。

### 使用场景

- 场景：删 Prefetch 或直接删 .evtx，且不会产生 1102。
- 命中条件：用户态进程删除上述路径下的 `.pf` 或 `.evtx`。
- 排除：System 修剪 Prefetch，以及事件日志服务的归档轮转。

## 51. Registry Run Key Persistence

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1547.001 |

### 页面原文

Detects creation or modification of autorun Run / RunOnce keys, a widely used persistence mechanism that survives reboot. Expected to fire on legitimate installers, so intended for the Advanced tier with tuning. Note: Rustinel sets TargetObject to the key path plus the value name (key\value), so the Run key paths are matched with a trailing separator and only write events (registry_set) can fire the rule. The written command is in Details.

### 说明

检测创建或修改自启动的 Run / RunOnce 键。这是用得很广、能熬过重启的持久化。预期会在合法安装器上响，所以打算放在 Advanced 层并调优。Rustinel 把 `TargetObject` 设成键路径加值名（`key\value`），所以 Run 键路径用尾部分隔符来匹配，并且只有写入事件（`registry_set`）能让规则开火。写入的命令在 `Details`。

### 使用场景

- 场景：写 Run / RunOnce，登录后自动执行。安装器也会写。
- 命中条件：`registry_set`，`TargetObject` 是带尾部分隔符的 Run 键加值名。命令在 `Details`。
- 层级：Advanced。

## 52. Rundll32 Execution Without Standard Arguments

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1218.011 |

### 页面原文

Detects rundll32.exe started with no arguments at all, the sacrificial process that Cobalt Strike and similar frameworks spawn and then inject into (spawnto). The command line has to end at the rundll32 image itself; a rundll32 invocation that names any DLL or entry point, with or without a .dll extension, is out of scope.

### 说明

检测 rundll32.exe 在完全没有参数的情况下启动。这是 Cobalt Strike 和同类框架拉起来再注入的牺牲进程（spawnto）。命令行必须结束在 rundll32 映像本身；任何点名了 DLL 或入口点的 rundll32 调用，不论有没有 `.dll` 扩展名，都不在范围内。

### 使用场景

- 场景：Cobalt Strike 的 spawnto，空参数的 rundll32 被拉起来再注入。
- 命中条件：命令行到 rundll32 映像就结束。
- 不覆盖：点了任何 DLL 或入口点的 rundll32。

## 53. Scheduled Task Creation via Schtasks

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1053.005 |

### 页面原文

Detects scheduled task creation through schtasks.exe. Adversaries use scheduled tasks for persistence, execution and privilege escalation. This broader process-creation variant is intended for Advanced because legitimate administration and software deployment also create tasks.

### 说明

检测经 schtasks.exe 创建计划任务。攻击者用计划任务做持久化、执行和提权。这是更宽的进程创建变体，打算放在 Advanced，因为合法的管理和软件部署也会创建任务。

### 使用场景

- 场景：用 schtasks 建计划任务。管理和部署软件也会这样。
- 命中条件：schtasks.exe 创建任务。
- 层级：Advanced。要看动作内容，用 4698 那条高危规则。

## 54. Windows Audit Policy Success or Failure Auditing Removed

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1562.002 |

### 页面原文

Detects Security event 4719 where success or failure auditing was removed from an audit subcategory (AuditPolicyChanges %%8448 "Success removed" or %%8450 "Failure removed"). Attackers disable auditing, for example with "auditpol /set /subcategory:... /success:disable", so later activity leaves no Security events. Only changes that remove auditing match; added auditing does not. 4719 is written under the "Audit Policy Change" subcategory, which is enabled for success by default.

### 说明

检测安全事件 4719，某个审计子类的成功或失败审计被去掉（AuditPolicyChanges `%%8448`「Success removed」或 `%%8450`「Failure removed」）。攻击者关掉审计，例如 `auditpol /set /subcategory:... /success:disable`，这样后面的活动不再留下安全事件。只有去掉审计的变更才匹配；加上审计不匹配。4719 写在「Audit Policy Change」子类下，该子类默认对成功开启。

### 使用场景

- 场景：关掉某个子类的成功或失败审计，让后续活动不再留安全日志。
- 命中条件：4719，且变更是 `%%8448` 或 `%%8450`。
- 不覆盖：把审计加上去。该子类默认已经对成功开启。

## 55. Winlogon Helper DLL or Shell Modification

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1547.004 |

### 页面原文

Detects writes to the Winlogon Userinit, Shell, Notify or Taskman values, which run an attacker-chosen binary at logon. Complements the Run-key persistence rule with a different key in the same technique family; commonly abused by commodity stealers. Note: Rustinel sets TargetObject to the key path plus the value name (key\value) and Details to the written value data. Shell and Userinit are ignored when set to their Windows defaults (explorer.exe and C:\Windows\system32\userinit.exe,); any other value, and any Taskman or Notify write, matches.

### 说明

检测写入 Winlogon 的 Userinit、Shell、Notify 或 Taskman。这些值会在登录时运行攻击者选定的二进制。它用同一技术族里的另一个键，补充 Run 键持久化规则；大众窃密程序常滥用。Rustinel 把 `TargetObject` 设成键路径加值名（`key\value`），`Details` 是写入的值数据。Shell 和 Userinit 被设成 Windows 默认值时忽略（`explorer.exe` 和 `C:\Windows\system32\userinit.exe,`）；任何其他值，以及任何 Taskman 或 Notify 写入，都匹配。

### 使用场景

- 场景：改 Winlogon，让登录时跑攻击者的二进制。
- 命中条件：Userinit、Shell、Notify、Taskman 被写入。Shell 和 Userinit 的 Windows 默认值忽略。
- 字段：`TargetObject` 是键加值名，`Details` 是写入的数据。

## 56. WMI Process Execution via WMIC

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Windows |
| ATT&CK | T1047 |

### 页面原文

Detects wmic.exe launching a process through the WMI process call create method. This living-off-the-land technique is used for local execution, lateral movement and post-exploitation automation. WMIC is deprecated and is not installed by default on current Windows 11 builds (it is an optional feature there), so this rule applies to hosts that still ship or have re-enabled wmic.exe: Windows 10, Windows Server, and older Windows 11.

### 说明

检测 wmic.exe 经 WMI 的 process call create 方法启动进程。这种就地取材的技术用于本地执行、横向移动和后渗透自动化。WMIC 已弃用，当前 Windows 11 默认不安装（在那里是可选功能），所以这条适用于仍然自带或重新启用了 wmic.exe 的主机：Windows 10、Windows Server，以及较老的 Windows 11。

### 使用场景

- 场景：用 wmic process call create 执行进程，包括横向移动。
- 命中条件：wmic.exe 的 process call create。
- 范围：当前 Windows 11 默认没有 wmic。适用于 Windows 10、Server，以及仍启用 wmic 的旧 Windows 11。

## 57. Certutil Used to Download Remote Content (Hunting)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Low（低） |
| 平台 | Windows |
| ATT&CK | T1105 |

### 页面原文

Broad hunting lead for certutil.exe used with URL-cache / download flags to retrieve remote content - a living-off-the-land technique. Expected to be noisy in environments where certutil is used for legitimate certificate work.

### 说明

宽的狩猎线索：certutil.exe 带 URL 缓存 / 下载开关去取远程内容。这是就地取材的技术。在 certutil 被用于合法证书工作的环境里，预期会吵。

### 使用场景

- 场景：狩猎 certutil 下载。不适合当作低噪声告警。
- 命中条件：certutil.exe 带 URL 缓存或下载开关。
- 噪声：合法证书操作会碰到。

## 58. File Timestamp Changed by Script Host

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Low（低） |
| 平台 | Windows |
| ATT&CK | T1070.006 |

### 页面原文

Hunting lead for timestomping: a script host (PowerShell, pwsh, wscript, cscript, mshta) changing the creation time of an executable or script file. Attackers back-date dropped payloads to blend in with system files and defeat timeline analysis. File-time changes by ordinary software are common, so the rule is limited to script-host actors and executable or script targets, and is a lead for an analyst rather than a verdict. Rustinel does not populate CreationUtcTime or PreviousCreationUtcTime, so the old and new times cannot be compared here.

### 说明

时间戳篡改的狩猎线索：脚本宿主（PowerShell、pwsh、wscript、cscript、mshta）修改可执行文件或脚本文件的创建时间。攻击者把丢下来的载荷日期改早，好混进系统文件并破坏时间线分析。普通软件改文件时间很常见，所以规则限定为脚本宿主作为行为者，目标是可执行文件或脚本，并且是给分析员的线索，不是结论。Rustinel 不填充 `CreationUtcTime` 和 `PreviousCreationUtcTime`，所以这里不能比较新旧时间。

### 使用场景

- 场景：狩猎脚本宿主改可执行文件或脚本的创建时间。是线索，不是判定。
- 命中条件：上述脚本宿主更改这类文件的创建时间。
- 不覆盖：不能比较改前改后的时间，这两个字段没有填充。普通软件改时间被「只限脚本宿主」挡住一部分。

## 59. Reconnaissance Command Burst (Hunting)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Low（低） |
| 平台 | Windows |
| ATT&CK | T1033 T1069.002 T1482 |

### 页面原文

Hunting signal for the built-in discovery commands that open nearly every hands-on-keyboard intrusion - privilege, group and domain-trust enumeration. These strings are consistently top-ranked in Red Canary and DFIR Report data. Wrong for alerting (administrators and scripts run them too), ideal for triage context and pivoting.

### 说明

几乎每次键盘操作的入侵开头都会用到的内建发现命令的狩猎信号：特权、组和域信任枚举。这些字符串在 Red Canary 和 DFIR Report 的数据里一直排在前面。拿来告警是错的（管理员和脚本也会跑），适合做分诊上下文和横向跳转。

### 使用场景

- 场景：狩猎入侵开头的 whoami、组枚举、域信任枚举。不要当告警。
- 命中条件：这类内建发现命令成串出现。
- 用途：分诊时提供上下文。管理员和脚本也会跑。

## 60. Renamed System Binary Execution

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Low（低） |
| 平台 | Windows |
| ATT&CK | T1036.003 |

### 页面原文

Detects a well-abused Windows system binary running under a different file name. The PE version resource (OriginalFileName) is baked in at build time and survives a copy or rename, so a process whose OriginalFileName is PowerShell, cmd, wscript, mshta, rundll32 or similar while its Image has another name is evading name-based detections (and often application control) with a renamed copy. Each pair is matched separately so a binary is only compared with the names it legitimately ships under. The level is low on purpose: Rustinel emits only the highest-severity rule per event, so a renamed binary that also trips a specific rule (a renamed netsh or bitsadmin) is reported by that rule, and this one covers the rest.

### 说明

检测一个常被滥用的 Windows 系统二进制在另一个文件名下运行。PE 版本资源里的 OriginalFileName 在构建时写死，复制或改名后仍然在。所以一个进程的 OriginalFileName 是 PowerShell、cmd、wscript、mshta、rundll32 一类，而它的 Image 是另一个名字，就是在用改名副本躲开基于名字的检测（也常常躲开应用程序控制）。每一对单独匹配，这样二进制只和它合法发行时的那些名字比较。级别故意放低：Rustinel 每个事件只发出最高严重级别的规则，所以一个同时还触发了具体规则的改名二进制（改名的 netsh 或 bitsadmin）会由那条规则报告，这一条覆盖剩下的。

### 使用场景

- 场景：系统二进制被改名后运行，躲开按文件名的检测。
- 命中条件：OriginalFileName 与 Image 文件名不是它合法对应的那一对。
- 级别故意为低：同一事件若有更高规则命中，这条不会出现在告警里。

## 61. Scheduled Task Registered With Generic System-Looking Name (Hunting)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Low（低） |
| 平台 | Windows |
| ATT&CK | T1053.005 |

### 页面原文

Detects a scheduled task registered (TaskScheduler event 106) in the task scheduler root folder with a generic, system-looking name such as "Updater", "WindowsUpdate" or "SystemCheck" and no vendor folder. Persistence tooling often names tasks to blend in this way. This is a low-confidence lead: the event carries only the task name and the registering user, never the task action (TaskContent is not populated on task_creation), so the rule cannot tell a benign updater from a malicious one. Pair with the Security 4698 rule "Scheduled Task Registered With Suspicious Action", which reads the action. Requires the Microsoft-Windows-TaskScheduler/Operational channel.

### 说明

检测在任务计划程序根文件夹里注册的计划任务（TaskScheduler 事件 106），名字是看起来像系统的泛名，例如 “Updater”、“WindowsUpdate” 或 “SystemCheck”，并且没有厂商文件夹。持久化工具经常这样起名来混进去。这是低置信线索：事件只带任务名和注册用户，永远没有任务动作（`task_creation` 上不填充 `TaskContent`），所以规则分不出良性更新器和恶意任务。应和安全事件 4698 的规则「Scheduled Task Registered With Suspicious Action」配对，那条能读到动作。需要 `Microsoft-Windows-TaskScheduler/Operational` 通道。

### 使用场景

- 场景：狩猎根目录下名叫 Updater、WindowsUpdate、SystemCheck 的计划任务。低置信。
- 命中条件：TaskScheduler 106，任务在根文件夹，名字是这类泛名，且没有厂商文件夹。
- 不覆盖：事件里没有动作。`TaskContent` 在 `task_creation` 上不填充。要看动作，用 4698 那条。
- 依赖：TaskScheduler/Operational 通道。

## 62. XMRig Coinminer

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | Low（低） |
| 平台 | Windows |
| ATT&CK | T1496 |

### 页面原文

Detects the presence of an XMRig-style cryptominer (Windows PE binaries) from at least two independent marker classes (identity, pool protocol, algorithm, public pool). A match shows miner software is on disk; it does not prove unauthorized or malicious use, so triage against approved mining before escalating.

### 说明

从至少两类互相独立的标记检测 XMRig 风格挖矿程序（Windows PE）。标记类包括身份、矿池协议、算法、公共矿池。命中说明磁盘上有矿工程序，不说明未经授权或恶意使用。升级之前先对照已批准的挖矿做分诊。

### 使用场景

- 场景：磁盘上出现 XMRig 一类 PE 矿工。
- 命中条件：YARA 至少命中两类标记。
- 不覆盖：不证明正在挖或未授权。

## 63. File Renamed to Ransomware-Style Extension

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Informational（信息） |
| 平台 | Windows |
| ATT&CK | T1486 |

### 页面原文

Base rule for the mass-rename correlation: a file renamed so that it ends in an extension typical of ransomware (.locked, .encrypted, .crypted, .crypt, .enc, .ransom, .lockbit, .wncry or a variant embedding one of those words). One match is ordinary (a user can name a file anything), so this rule is informational on its own; the correlation "Mass File Rename to Ransomware-Style Extension" is the detection. Both load together.

### 说明

批量重命名关联的基规则：文件被重命名，新名字以勒索软件典型扩展名结尾，包括 `.locked`、`.encrypted`、`.crypted`、`.crypt`、`.enc`、`.ransom`、`.lockbit`、`.wncry`，或嵌入这些词的变体。一次命中是普通的，所以这条自己只是 informational。检测是关联规则「Mass File Rename to Ransomware-Style Extension」。两条一起加载。

### 使用场景

- 场景：给批量改扩展名规则提供单次事件。不要单独当告警。
- 命中条件：一次重命名落到上述扩展名。
- 依赖：和 High 关联规则一起加载。

## 64. User Account Created

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Informational（信息） |
| 平台 | Windows |
| ATT&CK | T1136.001 T1136.002 |

### 页面原文

Detects Security event 4720, a user account created. On its own this is routine administration, so it is a hunting lead and the base event for the "Account Created and Added to Privileged Group" correlation. Requires the "User Account Management" audit subcategory (on by default for success).

### 说明

检测安全事件 4720，一个用户账号被创建。单独看这是日常管理，所以它是狩猎线索，也是「Account Created and Added to Privileged Group」关联的基事件。需要审计子类「User Account Management」（成功审计默认打开）。

### 使用场景

- 场景：账号被创建。单独出现是日常管理，也是「创建后加入特权组」关联的输入。
- 命中条件：4720。
- 依赖：User Account Management，成功审计默认开。
- 不要单独当高置信告警。
