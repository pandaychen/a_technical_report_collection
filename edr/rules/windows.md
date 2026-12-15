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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_lsass_comsvcs_minidump.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: LSASS Memory Dump via comsvcs.dll MiniDump
id: 7d2a8f31-4b6c-49e0-a1f8-3c5d9e0b2a05
status: experimental
description: >
  Detects rundll32 calling the MiniDump export of comsvcs.dll to dump the
  memory of a process (typically LSASS) for offline credential extraction.
  The rule requires rundll32, comsvcs.dll and the export call together, with
  the export directly after the DLL name. The export is matched by name and by
  ordinal (#24, including the zero-padded and negative-wraparound spellings),
  since calling it by ordinal is the standard way to dodge rules that key on
  the string MiniDump. This is a high-confidence, low-noise credential-access
  technique with virtually no legitimate use.
references:
  - https://attack.mitre.org/techniques/T1003/001/
  - https://lolbas-project.github.io/lolbas/Libraries/Comsvcs/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.credential-access
  - attack.t1003.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_rundll32:
    - Image|endswith: '\rundll32.exe'
    - OriginalFileName: 'RUNDLL32.EXE'
  selection_export:
    # comsvcs[.dll] followed directly by the export: MiniDump / MiniDumpW, or
    # ordinal #24 (#+24, #024, #+00024 ... but not #240 or #124), or
    # #-4294967272, which wraps to ordinal 24 as a 32-bit value.
    CommandLine|re: '(?i)comsvcs(\.dll)?["'']?[,\s]+(minidump|#\+?0*24($|[^0-9])|#-4294967272)'
  condition: selection_rundll32 and selection_export
falsepositives:
  - None expected; legitimate use of comsvcs MiniDump is extremely rare.
level: critical
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_procdump_lsass.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: LSASS Memory Dump via Procdump
id: 04d66f93-97ae-4674-96a8-1bb524a1da60
status: experimental
description: >
  Detects Sysinternals Procdump being used to dump the memory of LSASS for
  offline credential extraction, including when the binary has been renamed.
  The rule requires all three parts together: Procdump identity (its original
  file name, which survives renaming, or its image name), LSASS as the dump
  target, and a dump-type flag (-ma, -mm, -mp, -mt, -mk, -mc, -md). Procdump
  is the most common real-world LSASS dump method because it is
  Microsoft-signed and allowlist-friendly.
references:
  - https://attack.mitre.org/techniques/T1003/001/
  - https://lolbas-project.github.io/lolbas/OtherMSBinaries/Procdump/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.credential-access
  - attack.t1003.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_tool:
    - OriginalFileName: 'procdump'
    - Image|endswith:
        - '\procdump.exe'
        - '\procdump64.exe'
  selection_lsass:
    # LSASS as its own argument (lsass, lsass.exe, "lsass.exe"), not a substring
    # of an output file name such as lsass_notes.dmp.
    CommandLine|re: '(?i)(^|[\s"''\\])lsass(\.exe)?($|[\s"''])'
  selection_dump:
    CommandLine|contains|windash:
      - ' -ma '
      - ' -mm '
      - ' -mp '
      - ' -mt '
      - ' -mk '
      - ' -mc '
      - ' -md '
  condition: selection_tool and selection_lsass and selection_dump
falsepositives:
  - Security teams that intentionally dump LSASS for forensic capture; add a
    host-level exception for those hosts rather than weakening the rule.
level: critical
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_account_created_and_privileged.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Account Created and Added to Privileged Group
id: 410d4870-cc7e-4cc9-a551-0fb32c136c7e
status: experimental
description: >
  Correlation: the same logon session creates a user account (Security 4720) and
  adds a member to a privileged group (the "Member Added to Privileged Group"
  rule) within ten minutes. Creating an account and immediately making it an
  administrator is a typical backdoor-account sequence, and much stronger than
  either event alone. Grouped by SubjectLogonId so unrelated administrators do
  not combine. Needs both audit subcategories: "User Account Management" and
  "Security Group Management".
references:
  - https://attack.mitre.org/techniques/T1136/001/
  - https://attack.mitre.org/techniques/T1098/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1136.001
  - attack.t1098
correlation:
  type: temporal
  rules:
    - 3feb077a-6922-4052-93b8-7b95156ca1e5
    - 859d9985-7720-42b1-a557-c1f6f8972642
  group-by:
    - SubjectLogonId
  timespan: 10m
falsepositives:
  - Provisioning scripts that create an account and grant administrative rights
    in one session; filter on SubjectUserName for the provisioning account.
level: high
rustinel:
  telemetry:
    - security
  expected_false_positive_level: medium
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_ntds_dit_extraction.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Active Directory Database (NTDS.dit) Extraction via ntdsutil IFM
id: a3c7e9b4-2f81-4d56-8c0a-6b2d1f4e9c22
status: experimental
description: >
  Detects extraction of the Active Directory database through ntdsutil
  Install From Media (IFM): ntdsutil.exe asked to create a full, RODC or
  SYSVOL IFM set. On a domain controller this yields every domain credential
  and is a critical credential-access technique. Copying or opening ntds.dit
  with other tools is covered by the separate NTDS.dit file copy rule.
references:
  - https://attack.mitre.org/techniques/T1003/003/
  - https://lolbas-project.github.io/lolbas/Binaries/Ntdsutil/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.credential-access
  - attack.t1003.003
logsource:
  category: process_creation
  product: windows
detection:
  selection_ntdsutil:
    - Image|endswith: '\ntdsutil.exe'
    - OriginalFileName: 'ntdsutil.exe'
  selection_ifm:
    CommandLine|contains: 'ifm'
  selection_create:
    CommandLine|contains:
      - 'create full'
      - 'create rodc'
      - 'create sysvol full'
      - 'create sysvol rodc'
  condition: selection_ntdsutil and selection_ifm and selection_create
falsepositives:
  - Legitimate domain controller backup or migration performed by administrators.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/ps_script_win_susp_amsi_bypass.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: AMSI Bypass Pattern in PowerShell ScriptBlock
id: 31ddbaff-1a32-4eb6-b7ce-647b59aeb901
status: experimental
description: >
  Detects PowerShell ScriptBlock content that combines an internal AMSI object or
  field with the operation used to tamper with it: setting amsiInitFailed or
  amsiContext through reflection, reflecting into AmsiUtils, or patching
  AmsiScanBuffer / AmsiOpenSession in memory. Almost every PowerShell offensive
  framework disables AMSI first, so catching the bypass catches the family
  rather than the sample. A bare mention of these names is not enough: defensive
  scripts, detection content and security documentation use the same tokens, so
  the rule requires the name together with a reflection or memory-write call.
  Requires PowerShell ScriptBlock logging (ps_script telemetry).
references:
  - https://attack.mitre.org/techniques/T1562/001/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  category: ps_script
  product: windows
detection:
  # Reflection onto the amsi fields: GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
  field_name:
    ScriptBlockText|contains:
      - 'amsiInitFailed'
      - 'amsiContext'
      - 'AmsiUtils'
  field_tamper:
    ScriptBlockText|contains:
      - 'SetValue('
      - 'NonPublic,Static'
      - 'NonPublic, Static'
      - 'WriteInt32'
      - 'WriteInt64'
  # In-memory patch of the scan entry points.
  patch_name:
    ScriptBlockText|contains:
      - 'AmsiScanBuffer'
      - 'AmsiOpenSession'
  patch_tamper:
    ScriptBlockText|contains:
      - 'VirtualProtect'
      - 'WriteProcessMemory'
      - 'GetProcAddress'
      - 'Marshal]::Copy'
      - 'Marshal.Copy'
  condition: (field_name and field_tamper) or (patch_name and patch_tamper)
falsepositives:
  - Security tooling, red-team frameworks and AMSI test harnesses.
level: high
rustinel:
  telemetry:
    - ps_script
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ScriptBlockText"
      guidance: "Security tooling and AMSI test harnesses trigger the rule; exclude by script path or hash on those hosts."
  negatives:
    - reason: "tamper primitive with no AMSI target"
      fields:
        ScriptBlockText: "$obj.GetType().GetField('x','NonPublic,Static').SetValue($null,$true)"
    - reason: "AMSI name in a comment only"
      fields:
        ScriptBlockText: "# amsiContext is documented at https://learn.example.test"
    - reason: "memory API with no AMSI target"
      fields:
        ScriptBlockText: "Add-Type -MemberDefinition '[DllImport(\"kernel32\")] public static extern bool VirtualProtect(IntPtr a,UIntPtr b,uint c,out uint d);' -Name K -Namespace W"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_bcdedit_recovery_tamper.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Boot Recovery Tampering via bcdedit or wbadmin
id: e86de5fe-3908-4a95-b4e8-930a93bf4555
status: experimental
description: >
  Detects disabling of Windows automatic boot recovery via bcdedit, or deletion
  of backup catalogs / system-state backups via wbadmin. These steps fire in
  virtually every human-operated ransomware chain, usually within seconds of the
  already-covered vssadmin shadow-copy deletion, and precede encryption. Also
  detects forcing safe-mode boot (bcdedit /set safeboot), which ransomware uses
  to restart into a mode where security agents do not run.
references:
  - https://attack.mitre.org/techniques/T1490/
  - https://attack.mitre.org/techniques/T1562/009/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-19
tags:
  - attack.impact
  - attack.t1490
  - attack.defense-evasion
  - attack.t1562.009
logsource:
  category: process_creation
  product: windows
detection:
  selection_bcdedit:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains:
      - 'recoveryenabled no'
      - 'recoveryenabled off'
      - 'bootstatuspolicy ignoreallfailures'
  selection_bcdedit_safeboot:
    Image|endswith: '\bcdedit.exe'
    CommandLine|contains|all:
      - '/set'
      - 'safeboot'
  selection_wbadmin_catalog:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains|all:
      - 'delete'
      - 'catalog'
  selection_wbadmin_systemstate:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains|all:
      - 'delete'
      - 'systemstatebackup'
  selection_wbadmin_backup:
    Image|endswith: '\wbadmin.exe'
    CommandLine|contains|all:
      - 'delete'
      - 'backup'
  condition: selection_bcdedit or selection_bcdedit_safeboot or selection_wbadmin_catalog or selection_wbadmin_systemstate or selection_wbadmin_backup
falsepositives:
  - Essentially none; no routine administrative workflow disables boot recovery.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/windows/win_susp_cobaltstrike_beacon.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule win_susp_cobaltstrike_beacon
{
    meta:
        id = "yara-win-cobaltstrike-beacon"
        description = "Detects Cobalt Strike beacon stager and configuration artifacts in Windows PE images (beacon command markers, default named-pipe and spawnto strings). Caveat: on-disk beacons are usually packed, so a disk scan alone misses many samples; enable scanner.yara_memory_* memory scanning for full coverage."
        author = "rustinel-rules"
        date = "2026-07-09"
        reference = "https://attack.mitre.org/software/S0154/"
        software = "S0154"
        attack = "T1219"
        level = "high"
        severity = "high"
        os = "windows"
        telemetry = "file_scan"
        expected_false_positive_level = "low"
        test_status = "atomic"

    strings:
        // Beacon DLL names.
        $name1 = "beacon.dll" ascii wide nocase
        $name2 = "beacon.x64.dll" ascii wide nocase
        // Internal format strings from the beacon implementation.
        $fmt1 = "%s as %s\\%s: %d" ascii
        $fmt2 = "%s.4%08x%08x%08x%08x%08x.%08x%08x%08x%08x%08x%08x%08x.%s" ascii
        // Default spawn-to and named-pipe artifacts.
        $pipe1 = "\\\\%s\\pipe\\msagent_" ascii wide
        $pipe2 = "\\\\.\\pipe\\MSSE-" ascii wide
        $pipe3 = "could not spawn %s" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 50MB and
        // Two independent marker classes (name, format string, pipe/spawn); a
        // single default string is not sufficient.
        (
            (any of ($name*) and any of ($fmt*)) or
            (any of ($name*) and any of ($pipe*)) or
            (any of ($fmt*) and any of ($pipe*))
        )
}
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_dsrm_password_set.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: DSRM Administrator Password Set
id: 91ecb87b-035a-4745-86b6-7b047feca9b9
status: experimental
description: >
  Detects Security event 4794, written when an attempt is made to set the
  Directory Services Restore Mode (DSRM) administrator password on a domain
  controller. Attackers set it (ntdsutil "set dsrm password" or mimikatz) to keep
  a backdoor local administrator on the DC that survives domain password
  resets. Any occurrence outside planned DC recovery preparation is suspicious.
  Requires the "User Account Management" audit subcategory.
references:
  - https://attack.mitre.org/techniques/T1098/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4794
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.t1098
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4794
  condition: selection
falsepositives:
  - Planned DC recovery preparation by directory administrators.
level: high
rustinel:
  telemetry:
    - security
  expected_false_positive_level: low
  test_status: manual
  test_reason: >
    The event is written only on a domain controller, which hosted CI runners
    are not. Logic is covered by unit fixtures in tests/tools.
  tuning:
    - surface: "SubjectUserName"
      guidance: "Filter the directory administrator who prepares DC recovery."
    - surface: "EventID"
      guidance: "4794 is the whole signal."
  negatives:
    - reason: "ordinary password reset"
      fields:
        EventID: "4724"
    - reason: "password change"
      fields:
        EventID: "4723"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/registry_event_win_susp_ifeo_debugger.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: IFEO Debugger or SilentProcessExit Hijack
id: cda4a133-fe67-4aa6-815d-f8c69ff16828
status: experimental
description: >
  Detects registry writes that attach a Debugger to an Image File Execution
  Options entry, set the IFEO GlobalFlag to 0x200 (enabling SilentProcessExit
  monitoring), or register a SilentProcessExit MonitorProcess. The
  sticky-keys / accessibility-feature variant of this yields a SYSTEM shell at
  the lock screen with no malware on disk and is still routinely found in
  incident response.
  Note: Rustinel sets TargetObject to the key path plus the value name
  (key\value) and Details to the written value data. Debugger and
  MonitorProcess are matched by exact value name; GlobalFlag only when set to
  DWORD 0x200, so unrelated gflags tuning does not match.
references:
  - https://attack.mitre.org/techniques/T1546/008/
  - https://attack.mitre.org/techniques/T1546/012/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1546.008
  - attack.t1546.012
logsource:
  category: registry_set
  product: windows
detection:
  selection_ifeo_path:
    TargetObject|contains: '\Image File Execution Options\'
  selection_debugger:
    TargetObject|endswith: '\Debugger'
  selection_globalflag:
    TargetObject|endswith: '\GlobalFlag'
    Details: 'DWORD (0x00000200)'
  selection_spe:
    TargetObject|contains: '\SilentProcessExit\'
    TargetObject|endswith: '\MonitorProcess'
  condition: >
    (selection_ifeo_path and (selection_debugger or selection_globalflag))
    or selection_spe
falsepositives:
  - Developer tooling that attaches a debugger on launch (WinDbg, gflags) on dev
    workstations; filter those hosts rather than weakening the rule.
level: high
rustinel:
  telemetry:
    - registry_set
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/ps_module_win_susp_offensive_cmdlet.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Known Offensive PowerShell Cmdlet Invoked
id: 92557796-ce11-410a-b976-dd63dd189b82
status: experimental
description: >
  Detects PowerShell Module Logging (4103) recording a command invocation of a
  well-known offensive-framework cmdlet: PowerSploit, Empire, Nishang or
  BloodHound/Inveigh collectors (Invoke-Mimikatz, Invoke-Kerberoast,
  Invoke-ReflectivePEInjection, Invoke-Shellcode, Invoke-TokenManipulation,
  Get-GPPPassword, Invoke-DCSync, Invoke-BloodHound, Invoke-Inveigh,
  Invoke-PSInject, Invoke-WMIExec, Invoke-SMBExec, Get-Keystrokes). Matching the
  command name works even when the payload is loaded in memory and never touches
  disk. Renamed functions evade it; it complements, not replaces, behavioural
  rules. Requires PowerShell Module Logging with `ModuleNames` set to `*`.
  Windows PowerShell 5.1 only.
references:
  - https://attack.mitre.org/techniques/T1059/001/
  - https://github.com/PowerShellMafia/PowerSploit
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: ps_module
  product: windows
detection:
  # Anchored to the CommandInvocation record so the name appearing as data (a
  # module manifest, help text, a path) does not match.
  selection:
    Payload|re: '(?i)CommandInvocation\((Invoke-Mimikatz|Invoke-Kerberoast|Invoke-ReflectivePEInjection|Invoke-Shellcode|Invoke-TokenManipulation|Get-GPPPassword|Invoke-DCSync|Invoke-BloodHound|Invoke-Inveigh|Invoke-PSInject|Invoke-WMIExec|Invoke-SMBExec|Get-Keystrokes)\)'
  condition: selection
falsepositives:
  - Authorized red-team and penetration-test tooling.
level: high
rustinel:
  telemetry:
    - ps_module
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "Payload"
      guidance: "Filter the red-team host once the engagement is authorised; the cmdlet list is anchored to CommandInvocation records."
    - surface: "User"
      guidance: "Filter the account that runs approved offensive tooling."
  negatives:
    - reason: "ordinary cmdlet"
      fields:
        Payload: "CommandInvocation(Get-ChildItem): \"Get-ChildItem\""
    - reason: "offensive name appearing only as data"
      fields:
        Payload: "ParameterBinding(Write-Output): name=\"InputObject\"; value=\"Invoke-Mimikatz\""
    - reason: "lookalike function name"
      fields:
        Payload: "CommandInvocation(Invoke-MimikatzDocs): \"Invoke-MimikatzDocs\""
    - reason: "process listing"
      fields:
        Payload: "CommandInvocation(Get-Process): \"Get-Process\""
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/file_rename_win_ransomware_mass_rename.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Mass File Rename to Ransomware-Style Extension
id: d0e8f644-2661-4f99-b1b2-69eb70abe050
status: experimental
description: >
  Detects one process renaming at least 50 files to a ransomware-style extension
  within a minute, the signature of file-encrypting ransomware stamping its
  extension on victim files. A single rename or a handful (an encryption
  utility, a backup job) stays below the threshold. Correlates the matches of
  "File Renamed to Ransomware-Style Extension" per process ID.
  Raise or lower the threshold to tune; ransomware that renames to a random or
  unlisted extension is not seen.
references:
  - https://attack.mitre.org/techniques/T1486/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.impact
  - attack.t1486
correlation:
  type: event_count
  rules:
    - 67826ffc-22c4-4418-a5c4-27da63f13306
  group-by:
    - ProcessId
  timespan: 1m
  condition:
    gte: 50
falsepositives:
  - Bulk encryption or archiving jobs that name every output .enc or .crypt.
    Filter the process image on the base rule.
level: high
rustinel:
  telemetry:
    - file_rename
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "gte"
      guidance: "Raise the count if a bulk-archiving job approaches 50 matching renames a minute; lower it only with the base rule's Image filter in place."
    - surface: "Image"
      guidance: "Filter the encryption or backup tool on the base rule, not here: the correlation counts only what the base rule matches."
  negatives:
    - reason: "49 ransomware-style renames from one process, one below the threshold"
      fields:
        TargetFilename: "C:\\Users\\alice\\Documents\\doc.locked"
        Image: "C:\\Windows\\System32\\cmd.exe"
        count: 49
    - reason: "many renames to an ordinary extension"
      fields:
        TargetFilename: "C:\\Users\\alice\\Documents\\photo.bak"
        Image: "C:\\Windows\\System32\\cmd.exe"
        count: 80
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/windefend_win_realtime_protection_disabled.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Microsoft Defender Real-Time Protection Disabled
id: e06d7901-46b7-4fe9-a7cb-bbcab05ac0b1
status: experimental
description: >
  Detects Microsoft Defender Operational event 5001, written when real-time
  protection is disabled. Attackers and malware switch it off (Set-MpPreference,
  registry, Group Policy) before running tools. The event is written however the
  protection was disabled, including by a user in the Windows Security app.
  Reads the `Microsoft-Windows-Windows Defender/Operational` channel; check it
  is enabled with `wevtutil gl "Microsoft-Windows-Windows Defender/Operational"`.
references:
  - https://attack.mitre.org/techniques/T1562/001/
  - https://learn.microsoft.com/en-us/defender-endpoint/troubleshoot-microsoft-defender-antivirus
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  product: windows
  service: windefend
detection:
  selection:
    EventID: 5001
  condition: selection
falsepositives:
  - Administrators temporarily disabling protection for troubleshooting, or a
    third-party AV registering itself and switching Defender to passive mode.
level: high
rustinel:
  telemetry:
    - windefend
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "EventID"
      guidance: "5001 is the whole signal; correlate with a change ticket before tuning."
    - surface: "Channel"
      guidance: "Keep the rule on the Defender Operational channel."
  negatives:
    - reason: "real-time protection enabled"
      fields:
        EventID: "5000"
    - reason: "malware detected"
      fields:
        EventID: "1116"
    - reason: "configuration changed"
      fields:
        EventID: "5004"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/registry_event_win_defender_tamper.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Microsoft Defender Tampering via Registry
id: b2c3d4e5-8f90-4123-8b4c-5d6e7f801a11
status: experimental
description: >
  Detects registry writes that disable core Microsoft Defender protections
  such as anti-spyware, real-time monitoring and behavior monitoring by setting
  the matching Disable* value to 1. Commonly used to blind endpoint defenses
  prior to payload execution.
  Note: Rustinel sets TargetObject to the key path plus the value name
  (key\value) and Details to the written value data, so the rule matches the
  exact value name and requires DWORD 1. Writes that set the value back to 0
  (re-enabling protection) do not match.
references:
  - https://attack.mitre.org/techniques/T1562/001/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  category: registry_set
  product: windows
detection:
  selection_path:
    TargetObject|contains: '\Windows Defender'
  selection_value:
    TargetObject|endswith:
      - '\DisableAntiSpyware'
      - '\DisableRealtimeMonitoring'
      - '\DisableBehaviorMonitoring'
      - '\DisableScanOnRealtimeEnable'
      - '\DisableOnAccessProtection'
      - '\DisableIOAVProtection'
  selection_disabled:
    Details: 'DWORD (0x00000001)'
  condition: selection_path and selection_value and selection_disabled
falsepositives:
  - Authorized AV migration or managed GPO changes.
level: high
rustinel:
  telemetry:
    - registry_set
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/ps_module_win_susp_defender_tamper.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Microsoft Defender Weakened via PowerShell Cmdlet
id: 3781aa92-44a2-4a03-a2d0-c8fb08e1110e
status: experimental
description: >
  Detects PowerShell Module Logging (4103) showing Add-MpPreference or
  Set-MpPreference binding a Defender exclusion (ExclusionPath, ExclusionExtension,
  ExclusionProcess) or switching protection off (DisableRealtimeMonitoring,
  DisableIOAVProtection, DisableBehaviorMonitoring, DisableScriptScanning set to
  true). Attackers exclude their staging directory or disable scanning before
  dropping tools. The match is on the cmdlet parameter binding in `Payload`, so
  it holds on localized Windows and for every host (console, ISE, remoting, a
  script file). Requires PowerShell Module Logging with `ModuleNames` set to `*`;
  without it PowerShell never writes 4103. Windows PowerShell 5.1 only; `pwsh`
  is not collected.
references:
  - https://attack.mitre.org/techniques/T1562/001/
  - https://learn.microsoft.com/en-us/powershell/module/defender/add-mppreference
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  category: ps_module
  product: windows
detection:
  selection_exclusion:
    Payload|re: '(?i)ParameterBinding\((Add|Set)-MpPreference\):\s*name="Exclusion(Path|Extension|Process)"'
  selection_disable:
    Payload|re: '(?i)ParameterBinding\(Set-MpPreference\):\s*name="Disable(RealtimeMonitoring|IOAVProtection|BehaviorMonitoring|ScriptScanning)";\s*value="(True|1|\$true)"'
  condition: selection_exclusion or selection_disable
falsepositives:
  - Administrators adding vetted exclusions for backup, database or developer
    tooling; filter on the excluded path or on the invoking user.
level: high
rustinel:
  telemetry:
    - ps_module
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Payload"
      guidance: "Filter the excluded path or value of a vetted exclusion once the owner is known."
    - surface: "User"
      guidance: "Filter the account that runs approved Defender configuration."
  negatives:
    - reason: "disable switch set to false"
      fields:
        Payload: "ParameterBinding(Set-MpPreference): name=\"DisableRealtimeMonitoring\"; value=\"False\""
    - reason: "unrelated preference"
      fields:
        Payload: "ParameterBinding(Set-MpPreference): name=\"ScanAvgCPULoadFactor\"; value=\"30\""
    - reason: "attack surface reduction rule list"
      fields:
        Payload: "ParameterBinding(Add-MpPreference): name=\"AttackSurfaceReductionRules_Ids\"; value=\"D4F940AB-401B-4EFC-AADC-AD5F3C50688A\""
    - reason: "read-only query"
      fields:
        Payload: "CommandInvocation(Get-MpPreference): \"Get-MpPreference\""
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/windows/win_susp_mimikatz_strings.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule win_susp_mimikatz_strings
{
    meta:
        id = "yara-win-mimikatz-strings"
        description = "Detects Mimikatz in Windows binaries via module::command strings, or a command string plus project identity. Static match only; it does not prove credentials were dumped."
        author = "rustinel-rules"
        date = "2026-06-03"
        reference = "https://attack.mitre.org/software/S0002/"
        software = "S0002"
        attack = "T1003.001"
        level = "high"
        severity = "high"
        os = "windows"
        telemetry = "file_scan"
        expected_false_positive_level = "low"
        test_status = "atomic"

    strings:
        // Module::command strings that only Mimikatz-derived code carries.
        $cmd1 = "sekurlsa::logonpasswords" ascii wide nocase
        $cmd2 = "sekurlsa::minidump" ascii wide nocase
        $cmd3 = "lsadump::sam" ascii wide nocase
        $cmd4 = "privilege::debug" ascii wide nocase
        $cmd5 = "kerberos::ptt" ascii wide nocase
        // Author / project identity.
        $id1 = "gentilkiwi" ascii wide nocase
        $id2 = "mimikatz" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and filesize < 50MB and
        (
            2 of ($cmd*) or
            (any of ($cmd*) and any of ($id*))
        )
}
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/windows/win_msfvenom_stager.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule win_msfvenom_meterpreter_stager
{
    meta:
        id = "yara-win-msfvenom-stager"
        description = "Detects Metasploit / Meterpreter Windows stage markers in PE images: a payload-identity string (metsrv, meterpreter) together with a channel, stdapi or reflective-loader marker. Static match only; it shows a Meterpreter-style payload is on disk, not that it was run."
        author = "rustinel-rules"
        date = "2026-07-09"
        reference = "https://docs.metasploit.com/docs/using-metasploit/advanced/meterpreter/meterpreter.html"
        attack = "T1105"
        level = "high"
        severity = "high"
        os = "windows"
        telemetry = "file_scan"
        expected_false_positive_level = "low"
        test_status = "atomic"

    strings:
        $id1 = "metsrv" ascii wide nocase
        $id2 = "meterpreter" ascii wide nocase
        $cmd1 = "core_channel_open" ascii wide nocase
        $cmd2 = "stdapi_" ascii wide nocase
        // ReflectiveLoader alone is shared by many tools; it only supports an identity match.
        $cmd3 = "ReflectiveLoader" ascii wide
    condition:
        uint16(0) == 0x5A4D and filesize < 50MB and
        // Metasploit has no ATT&CK software entry, so there is no software id.
        // One payload-identity marker plus one command/loader marker.
        any of ($id*) and any of ($cmd*)
}
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_ntds_dit_copy.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: NTDS.dit Copied or Accessed with a File Tool
id: 6228b718-bcc1-4901-80b9-e2a6fc23a4a6
status: experimental
description: >
  Detects a file-copy or file-access tool referencing ntds.dit on its command
  line: esentutl.exe with the /y or /vss copy switches, or cmd.exe,
  powershell.exe, pwsh.exe, robocopy.exe or xcopy.exe with a copy verb. This is
  the shadow-copy and raw-copy route to the Active Directory database, used
  when ntdsutil IFM is monitored or unavailable. Plain mentions of ntds.dit
  (echo, documentation, searches) do not match. The ntdsutil IFM route is
  covered by its own rule.
references:
  - https://attack.mitre.org/techniques/T1003/003/
  - https://lolbas-project.github.io/lolbas/Binaries/Esentutl/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.credential-access
  - attack.t1003.003
logsource:
  category: process_creation
  product: windows
detection:
  selection_ntds:
    CommandLine|contains: 'ntds.dit'
  selection_esentutl:
    - Image|endswith: '\esentutl.exe'
    - OriginalFileName: 'esentutl.exe'
  selection_esentutl_copy:
    CommandLine|contains|windash:
      - ' -y '
      - ' -vss '
  selection_copy_tool:
    - Image|endswith:
        - '\robocopy.exe'
        - '\xcopy.exe'
    - Image|endswith:
        - '\cmd.exe'
        - '\powershell.exe'
        - '\pwsh.exe'
      CommandLine|re: '(?i)(\bcopy\b|copy-item|\bcp\b|\brobocopy\b|\bxcopy\b)'
  condition: selection_ntds and ((selection_esentutl and selection_esentutl_copy) or selection_copy_tool)
falsepositives:
  - Domain controller backup or migration performed by administrators with copy tooling.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude the backup or migration tooling domain controllers run."
    - surface: "CommandLine"
      guidance: "Scope to domain controllers; elsewhere the name rarely appears."
  negatives:
    - reason: "searching for the name"
      fields:
        Image: "C:\\Windows\\System32\\findstr.exe"
        CommandLine: "findstr.exe ntds.dit notes.txt"
    - reason: "shell echoing the name"
      fields:
        Image: "C:\\Windows\\System32\\cmd.exe"
        CommandLine: "cmd.exe /c echo ntds.dit"
    - reason: "esentutl header dump, no copy"
      fields:
        Image: "C:\\Windows\\System32\\esentutl.exe"
        CommandLine: "esentutl.exe /mh C:\\Windows\\NTDS\\ntds.dit"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_office_spawning_shell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Office Application Spawning a Command Shell
id: c4a7f2e9-5d3b-4810-a6c1-9e0f3b7d2a03
status: experimental
description: >
  Detects a Microsoft Office application spawning a command interpreter or
  scripting host. This parent/child relationship is a hallmark of malicious
  macro and phishing execution chains.
references:
  - https://attack.mitre.org/techniques/T1566/001/
  - https://attack.mitre.org/techniques/T1059/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.initial-access
  - attack.t1566.001
  - attack.execution
  - attack.t1059
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\winword.exe'
      - '\excel.exe'
      - '\powerpnt.exe'
      - '\outlook.exe'
      - '\mspub.exe'
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Rare legitimate add-ins or templates that shell out to scripts.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/ps_script_win_susp_powershell_download_cradle.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: PowerShell Download-and-Execute Cradle
id: c3d4e5f6-9012-4234-9c5d-6e7f8a901a12
status: experimental
description: >
  Detects in-memory PowerShell download-and-execute cradles in script block
  logging: remote content fetched with Net.WebClient, Invoke-WebRequest (iwr),
  Invoke-RestMethod (irm) or BITS and then executed, either piped into
  Invoke-Expression (iex) or passed to it as a parenthesised expression. A core
  staging technique for fileless payload delivery. Mentioning the download and
  execution cmdlets is not enough: module manifests, help text and wrapper
  modules list those names without invoking them, so the rule requires the
  invocation syntax. Noisier in dev/admin environments where install one-liners
  (e.g. "iwr https://... | iex") are common, so placed in the Advanced tier.
  Requires PowerShell ScriptBlock logging (ps_script telemetry).
references:
  - https://attack.mitre.org/techniques/T1059/001/
  - https://attack.mitre.org/techniques/T1105/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.execution
  - attack.t1059.001
  - attack.command-and-control
  - attack.t1105
logsource:
  category: ps_script
  product: windows
detection:
  selection_remote:
    ScriptBlockText|contains:
      - 'http://'
      - 'https://'
      - 'ftp://'
  # Download expression piped straight into iex, on one line.
  selection_pipe:
    ScriptBlockText|re: '(?i)(Net\.WebClient|DownloadString|DownloadData|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b)[^\r\n]*\|\s*(iex|invoke-expression)\b'
  # iex / Invoke-Expression called on a parenthesised download expression.
  selection_wrap:
    ScriptBlockText|re: '(?i)\b(iex|invoke-expression)\s*\(+\s*(\(?\s*New-Object|\[?System\.Net|Invoke-WebRequest|Invoke-RestMethod|\biwr\b|\birm\b|\$[a-z_]\w*\.Download(String|Data))'
  # File download followed by execution of what was fetched, in the same block.
  selection_fetch_run:
    ScriptBlockText|re: '(?i)(DownloadFile|Start-BitsTransfer)\b[\s\S]{0,400}\b(Start-Process|Invoke-Item|iex|Invoke-Expression)\b'
  condition: selection_remote and (selection_pipe or selection_wrap or selection_fetch_run)
falsepositives:
  - Legitimate package/install one-liners and automation that fetch and run scripts.
level: high
rustinel:
  telemetry:
    - ps_script
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ScriptBlockText"
      guidance: "Allowlist the vendor install hosts your automation uses by URL prefix."
    - surface: "Path"
      guidance: "Exclude the signed automation scripts that fetch and run content on a schedule."
  negatives:
    - reason: "download to disk with no execution"
      fields:
        ScriptBlockText: "Invoke-WebRequest https://example.test/a.zip -OutFile C:\\Temp\\a.zip"
    - reason: "a documentation URL in output text"
      fields:
        ScriptBlockText: "Write-Host 'see https://example.test/docs for usage'"
    - reason: "local content piped to Invoke-Expression"
      fields:
        ScriptBlockText: "Get-Content .\\setup.ps1 | Invoke-Expression"
    - reason: "a REST call that parses JSON"
      fields:
        ScriptBlockText: "Invoke-RestMethod https://example.test/api/v1/status | ConvertTo-Json"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_registry_hive_dump.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Registry Hive Dump via reg.exe save
id: e7a1b9c2-4d6f-4a83-b2e5-1c0d9f3a4b20
status: experimental
description: >
  Detects reg.exe being used to export the SAM, SYSTEM or SECURITY hives, which
  together allow offline extraction of local account password hashes and
  secrets. A high-confidence credential-access technique with no common
  legitimate use.
references:
  - https://attack.mitre.org/techniques/T1003/002/
  - https://lolbas-project.github.io/lolbas/Binaries/Reg/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.credential-access
  - attack.t1003.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\reg.exe'
  selection_save:
    CommandLine|contains: ' save '
  selection_hive:
    CommandLine|contains:
      - 'hklm\sam'
      - 'hklm\system'
      - 'hklm\security'
  condition: selection_img and selection_save and selection_hive
falsepositives:
  - Rare administrative or backup workflows that export registry hives.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_regsvr32_remote_scriptlet.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Regsvr32 Remote Scriptlet Execution (Squiblydoo)
id: 9a0c3e75-6d8b-4f12-bc34-1e7a5d9c0b06
status: experimental
description: >
  Detects regsvr32.exe loading a remote or UNC-hosted scriptlet (scrobj) to
  proxy code execution and bypass application control. Known as the Squiblydoo
  technique; remote scriptlet registration has no common legitimate use.
references:
  - https://attack.mitre.org/techniques/T1218/010/
  - https://lolbas-project.github.io/lolbas/Binaries/Regsvr32/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.defense-evasion
  - attack.t1218.010
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\regsvr32.exe'
  selection_remote:
    CommandLine|contains:
      - 'scrobj'
      - '/i:http'
      - '/i:ftp'
      - '/i:\\\\'
  condition: selection_img and selection_remote
falsepositives:
  - Rare legitimate COM registration that loads scriptlets from a network share.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_susp_scheduled_task_action.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Scheduled Task Registered With Suspicious Action
id: 3a1cdc64-a2a1-444b-a04b-32a3f1d09a99
status: experimental
description: >
  Detects a scheduled task registered (Security 4698) or updated (4702) whose
  action runs a script host, command interpreter or LOLBin together with a
  suspicious payload indicator: an encoded PowerShell command, an inline script
  protocol, a remote URL or a user-writable path. The match is on the task
  definition XML itself, so it sees the action however the task was created
  (schtasks, PowerShell, COM or a remote RPC call).
  Requires the "Other Object Access Events" audit subcategory, which Windows
  leaves off by default: auditpol /set /subcategory:"Other Object Access Events"
  /success:enable.
references:
  - https://attack.mitre.org/techniques/T1053/005/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4698
  - https://github.com/SigmaHQ/sigma/blob/master/rules/windows/builtin/security/win_security_susp_scheduled_task_creation.yml
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-01
tags:
  - attack.execution
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1053.005
logsource:
  product: windows
  service: security
detection:
  # Payload indicators are read only from the action's <Command> and
  # <Arguments>: every task XML carries xmlns="http://schemas.microsoft.com/...",
  # so a bare 'http://' over the whole document would match any task.
  selection_registered:
    EventID: 4698
    TaskContent|re: '(?i)<Command>"?([^<"]*\\)?(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)(\.exe)?"?\s*</Command>'
  selection_updated:
    EventID: 4702
    TaskContentNew|re: '(?i)<Command>"?([^<"]*\\)?(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|bitsadmin|certutil)(\.exe)?"?\s*</Command>'
  payload_registered:
    TaskContent|re:
      - '(?i)<(Command|Arguments)>[^<]*(https?://|javascript:|vbscript:|\\Users\\|\\Temp\\|\\AppData\\|%TEMP%|%APPDATA%|%LOCALAPPDATA%)'
      # -e, -ec, -enc, -encodedcommand (or /...), first argument or later.
      - '(?i)<Arguments>([^<]*\s)?[-/]e(c|nc|ncodedcommand)?\s'
  payload_updated:
    TaskContentNew|re:
      - '(?i)<(Command|Arguments)>[^<]*(https?://|javascript:|vbscript:|\\Users\\|\\Temp\\|\\AppData\\|%TEMP%|%APPDATA%|%LOCALAPPDATA%)'
      - '(?i)<Arguments>([^<]*\s)?[-/]e(c|nc|ncodedcommand)?\s'
  condition: >
    (selection_registered and payload_registered)
    or (selection_updated and payload_updated)
falsepositives:
  - Rare administrative tasks that intentionally run scripts from user-writable
    locations or fetch remote content; filter on TaskName for those.
level: high
rustinel:
  telemetry:
    - security
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "TaskName"
      guidance: "Filter the task names of approved automation that runs scripts from user-writable locations."
    - surface: "TaskContent"
      guidance: "The rule reads only the action's Command and Arguments, so schema URLs in the XML never match."
  negatives:
    - reason: "task running a vendor agent"
      fields:
        EventID: "4698"
        TaskContent: "<Task xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\"><Actions><Exec><Command>C:\\Program Files\\Vendor\\agent.exe</Command></Exec></Actions></Task>"
    - reason: "task running a signed system tool with no payload"
      fields:
        EventID: "4698"
        TaskContent: "<Actions><Exec><Command>C:\\Windows\\System32\\cleanmgr.exe</Command><Arguments>/autoclean</Arguments></Exec></Actions>"
    - reason: "task deletion event"
      fields:
        EventID: "4699"
        TaskContent: "<Actions><Exec><Command>powershell.exe</Command><Arguments>-enc AAAA </Arguments></Exec></Actions>"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_audit_log_cleared.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Security Event Log Cleared
id: e813d6f6-5dbb-4587-a60e-20a04481fdc6
status: experimental
description: >
  Detects Security event 1102, written when the Security event log is cleared.
  Adversaries clear the log to destroy evidence. Unlike the command-line rule,
  this fires however the log was cleared (wevtutil, PowerShell, the Event Viewer
  GUI or an API call). 1102 is written regardless of audit policy, so it needs no
  extra configuration. The Subject* fields identify who cleared it.
references:
  - https://attack.mitre.org/techniques/T1070/001/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-1102
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1070.001
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 1102
  condition: selection
falsepositives:
  - Authorized log maintenance or imaging workflows; filter on SubjectUserName.
level: high
rustinel:
  telemetry:
    - security
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "SubjectUserName"
      guidance: "Filter the account that performs authorised log maintenance or imaging."
    - surface: "EventID"
      guidance: "The event ID is the whole signal; do not add other IDs to this rule."
  negatives:
    - reason: "logon"
      fields:
        EventID: "4624"
    - reason: "event logging service shutdown"
      fields:
        EventID: "1100"
    - reason: "process creation audit"
      fields:
        EventID: "4688"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_sc_stop_security.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Security Service Stop or Disable via sc or net
id: 43c59081-d5ec-4153-9e26-04e66e07461a
status: experimental
description: >
  Detects use of sc.exe or net.exe to stop, disable or delete a security service
  (Microsoft Defender, Defender for Endpoint, the Windows Security Center,
  Sysmon, or a common third-party EDR). This precedes payload deployment in most
  ransomware playbooks and covers the service-control route the Defender registry
  rule does not see. The service list is the intended tuning surface.
references:
  - https://attack.mitre.org/techniques/T1562/001/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_tool:
    Image|endswith:
      - '\sc.exe'
      - '\net.exe'
      - '\net1.exe'
    CommandLine|contains:
      - 'stop'
      - 'config'
      - 'delete'
      - 'disabled'
  selection_service:
    CommandLine|contains:
      - 'WinDefend'
      - 'Sense'
      - 'wscsvc'
      - 'SecurityHealthService'
      - 'WdNisSvc'
      - 'Sysmon'
      - 'Sysmon64'
      - 'CSFalconService'
      - 'SentinelAgent'
      - 'xagt'
      - 'MsSecFlt'
      - 'MDCoreSvc'
  condition: selection_tool and selection_service
falsepositives:
  - Authorized AV migration or uninstall maintenance; the service list is the
    tuning surface.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "selection_service"
      guidance: "The service list is the tuning surface: add or remove the security agents you run."
    - surface: "ParentImage"
      guidance: "Exclude the AV migration or uninstall tooling that stops the service during approved windows."
  negatives:
    - reason: "querying a security service"
      fields:
        Image: "C:\\Windows\\System32\\sc.exe"
        CommandLine: "sc.exe query WinDefend"
    - reason: "starting a security service"
      fields:
        Image: "C:\\Windows\\System32\\net.exe"
        CommandLine: "net.exe start WinDefend"
    - reason: "stopping an unrelated service"
      fields:
        Image: "C:\\Windows\\System32\\sc.exe"
        CommandLine: "sc.exe stop Spooler"
    - reason: "disabling an unrelated service"
      fields:
        Image: "C:\\Windows\\System32\\sc.exe"
        CommandLine: "sc.exe config Spooler start= disabled"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_service_installed_susp_binary.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Service Installed With Suspicious Binary Path (Security 4697)
id: 2095766d-dd72-41f2-b315-3438406c009a
status: experimental
description: >
  Detects Security event 4697 (a service was installed) whose binary path runs a
  script host or interpreter, uses %COMSPEC%, or points into a user-writable
  directory. This is the Security-log view of the service-install technique used
  by PsExec-style tools and malware loaders, and fires even when the System log
  7045 event is unavailable. Requires the "Security System Extension" audit
  subcategory, which Windows leaves off by default: auditpol /set
  /subcategory:"Security System Extension" /success:enable.
references:
  - https://attack.mitre.org/techniques/T1543/003/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4697
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.execution
  - attack.t1543.003
  - attack.t1569.002
logsource:
  product: windows
  service: security
detection:
  selection_event:
    EventID: 4697
  selection_interpreter:
    ServiceFileName|contains:
      - 'cmd.exe'
      - 'powershell.exe'
      - 'pwsh.exe'
      - 'rundll32.exe'
      - 'mshta.exe'
      - '%COMSPEC%'
  selection_path:
    ServiceFileName|contains:
      - '\Users\'
      - '\Temp\'
      - '\ProgramData\'
      - '\AppData\'
      - '\PSEXESVC'
  condition: selection_event and (selection_interpreter or selection_path)
falsepositives:
  - Management agents that install services from ProgramData.
level: high
rustinel:
  telemetry:
    - security
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ServiceFileName"
      guidance: "Filter management agents that legitimately install services from ProgramData."
    - surface: "SubjectUserName"
      guidance: "Filter the deployment account for software distribution."
  negatives:
    - reason: "vendor agent in Program Files"
      fields:
        EventID: "4697"
        ServiceFileName: "C:\\Program Files\\Vendor\\agent.exe"
    - reason: "svchost-hosted service"
      fields:
        EventID: "4697"
        ServiceFileName: "C:\\Windows\\System32\\svchost.exe -k netsvcs"
    - reason: "different event ID with a user-profile path"
      fields:
        EventID: "7045"
        ServiceFileName: "C:\\Users\\alice\\AppData\\Local\\x\\svc.exe"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_sid_history_added.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: SID History Added to Account
id: 619320af-9c50-44b8-8fe6-800b027b4802
status: experimental
description: >
  Detects Security events 4765 (SID History added to an account) and 4766 (an
  attempt to add SID History failed). SID History injection grants an account the
  privileges of another identity and is used for domain privilege escalation and
  persistence (mimikatz sid::patch, golden-ticket variants). Outside a domain
  migration, either event is a strong signal. Domain controllers only; requires
  the "User Account Management" audit subcategory.
references:
  - https://attack.mitre.org/techniques/T1134/005/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4765
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.privilege-escalation
  - attack.persistence
  - attack.t1134.005
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID:
      - 4765
      - 4766
  condition: selection
falsepositives:
  - Active Directory migrations that intentionally preserve SID History.
level: high
rustinel:
  telemetry:
    - security
  expected_false_positive_level: low
  test_status: manual
  test_reason: >
    SID History can only be written on a domain controller, which hosted CI
    runners are not. Logic is covered by unit fixtures in tests/tools.
  tuning:
    - surface: "SubjectUserName"
      guidance: "Filter the migration account during a planned AD migration."
    - surface: "EventID"
      guidance: "4765 and 4766 are the whole signal."
  negatives:
    - reason: "user account changed"
      fields:
        EventID: "4738"
    - reason: "user account created"
      fields:
        EventID: "4720"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/windows/win_susp_sliver_implant.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule win_susp_sliver_implant
{
    meta:
        id = "yara-win-sliver-implant"
        description = "Detects Sliver C2 implant artifacts (sliverpb protobuf package, RPC and transport markers) in Windows PE images. Requires a package marker plus an RPC/message marker. Static match only: packed or garble-obfuscated Go implants will not match."
        author = "rustinel-rules"
        date = "2026-07-09"
        reference = "https://attack.mitre.org/software/S0633/"
        software = "S0633"
        attack = "T1219"
        level = "high"
        severity = "high"
        os = "windows"
        telemetry = "file_scan"
        expected_false_positive_level = "low"
        test_status = "atomic"

    strings:
        // Go package / module paths compiled into the implant.
        $pkg1 = "sliverpb" ascii nocase
        $pkg2 = "bishopfox/sliver" ascii nocase
        $pkg3 = "sliver/protobuf" ascii nocase
        // Implant RPC and message types.
        $rpc1 = "SliverRPC" ascii nocase
        $rpc2 = ".(*Sliver" ascii
        $rpc3 = "GetReconfigureReq" ascii

    condition:
        uint16(0) == 0x5A4D and filesize < 100MB and
        // A package marker alone also matches Sliver client or server tooling and
        // research binaries; require an independent RPC/message marker as well.
        any of ($pkg*) and any of ($rpc*)
}
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_encoded_powershell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Suspicious Encoded PowerShell Command Line
id: 7f3a1c2e-4b5d-4e6f-8a90-1b2c3d4e5f60
status: stable
description: >
  Detects PowerShell started with an encoded command (-EncodedCommand), a
  common technique used to obfuscate malicious payloads delivered through
  scripts, macros, or living-off-the-land execution. The flag is matched as a
  whole argument for every spelling PowerShell accepts (-e, -ec, and any prefix
  of -EncodedCommand from -en up), so longer parameters such as -Encoding or
  -EncodedArguments do not match.
references:
  - https://attack.mitre.org/techniques/T1059/001/
  - https://attack.mitre.org/techniques/T1027/
author: rustinel-rules
date: 2026-06-03
modified: 2026-10-08
tags:
  - attack.execution
  - attack.t1059.001
  - attack.defense-evasion
  - attack.t1027
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_flag:
    # Dash may be - / en dash, em dash or horizontal bar. The optional groups
    # accept exactly the prefixes of "encodedcommand" (plus -ec), and the
    # argument must end at whitespace, a quote or the end of the line.
    CommandLine|re: '(?i)(^|[\s"''])[-/\x{2013}\x{2014}\x{2015}]e(c|n(c(o(d(e(d(c(o(m(m(a(n(d)?)?)?)?)?)?)?)?)?)?)?)?)?($|[\s"''])'
  condition: selection_img and selection_flag
falsepositives:
  - Legitimate administration tooling and installers occasionally use encoded commands.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/service_creation_win_susp_service_binary.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Suspicious Service Binary Path
id: d4e5f6a7-0123-4345-9d6e-7f8a9b012a13
status: experimental
description: >
  Detects creation of a Windows service whose binary is a command interpreter or
  resides in a user-writable / temporary location. Associated with PsExec-style
  lateral movement and service-based persistence. Some legitimate management
  agents install services from ProgramData, so placed in the Advanced tier.
references:
  - https://attack.mitre.org/techniques/T1543/003/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1543.003
logsource:
  category: service_creation
  product: windows
detection:
  selection_interpreter:
    ServiceFileName|contains:
      - 'cmd.exe'
      - 'powershell.exe'
      - 'pwsh.exe'
      - 'rundll32.exe'
      - 'mshta.exe'
      - '%COMSPEC%'
  selection_path:
    ServiceFileName|contains:
      - '\Users\'
      - '\Temp\'
      - '\ProgramData\'
      - '\AppData\'
      - '\PSEXESVC'
  condition: selection_interpreter or selection_path
falsepositives:
  - Some legitimate management agents install services from ProgramData.
level: high
rustinel:
  telemetry:
    - service_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ServiceFileName"
      guidance: "Add the ProgramData or AppData paths of management agents that install services from there."
    - surface: "ServiceName"
      guidance: "Filter the exact service names of those agents."
  negatives:
    - reason: "svchost-hosted service"
      fields:
        ServiceName: "Spooler"
        ServiceFileName: "C:\\Windows\\System32\\svchost.exe -k netsvcs"
    - reason: "vendor agent under Program Files"
      fields:
        ServiceName: "VendorAgent"
        ServiceFileName: "\"C:\\Program Files\\Vendor\\agent.exe\""
    - reason: "kernel driver service"
      fields:
        ServiceName: "vendrv"
        ServiceFileName: "C:\\Windows\\system32\\drivers\\vendrv.sys"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_uac_bypass_autoelevate.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: UAC Bypass via Auto-Elevating LOLBin
id: f2b8c4d1-6e90-4a27-9d3b-5a1c2e7f8b21
status: experimental
description: >
  Detects a known auto-elevating Windows binary (fodhelper, computerdefaults,
  sdclt, eventvwr, slui, wsreset) spawning a command interpreter or scripting
  host. These binaries are abused for UAC bypass by hijacking the registry keys
  they reference, resulting in an elevated child shell.
references:
  - https://attack.mitre.org/techniques/T1548/002/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.privilege-escalation
  - attack.defense-evasion
  - attack.t1548.002
logsource:
  category: process_creation
  product: windows
detection:
  selection_parent:
    ParentImage|endswith:
      - '\fodhelper.exe'
      - '\computerdefaults.exe'
      - '\sdclt.exe'
      - '\eventvwr.exe'
      - '\slui.exe'
      - '\wsreset.exe'
  selection_child:
    Image|endswith:
      - '\cmd.exe'
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\mshta.exe'
      - '\rundll32.exe'
      - '\regsvr32.exe'
      - '\wscript.exe'
      - '\cscript.exe'
  condition: selection_parent and selection_child
falsepositives:
  - Very rare; these binaries seldom spawn interpreters legitimately.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/image_load_win_susp_automation_dll.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Unmanaged PowerShell via Automation DLL in Foreign Host
id: 86c19f1a-add5-4553-9c24-f76e7fe3da9d
status: experimental
description: >
  Detects System.Management.Automation.dll being loaded by a process other than
  a known PowerShell host. Cobalt Strike powerpick, Empire psinject and most
  modern loaders run PowerShell without powershell.exe precisely to evade
  command-line rules; this catches the runtime instead of the command line.
  The host allowlist is the intended tuning surface.
references:
  - https://attack.mitre.org/techniques/T1059/001/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.execution
  - attack.t1059.001
logsource:
  category: image_load
  product: windows
detection:
  selection:
    ImageLoaded|endswith:
      - '\System.Management.Automation.dll'
      - '\System.Management.Automation.ni.dll'
  filter_hosts:
    # Full trusted paths, not basenames: a renamed or dropped copy named
    # powershell.exe in a user-writable folder is exactly the foreign host this
    # rule is meant to see.
    Image|re:
      - '(?i)^[a-z]:\\windows\\(system32|syswow64)\\windowspowershell\\v1\.0\\(powershell|powershell_ise)\.exe$'
      - '(?i)^[a-z]:\\program files( \(x86\))?\\powershell\\[0-9]+(-preview)?\\pwsh\.exe$'
      - '(?i)^[a-z]:\\program files\\windowsapps\\microsoft\.powershell_[^\\]+\\pwsh\.exe$'
      - '(?i)^[a-z]:\\windows\\(system32|syswow64)\\(wsmprovhost|sdiagnhost|dsac)\.exe$'
      - '(?i)^[a-z]:\\windows\\microsoft\.net\\framework(64)?\\v[0-9.]+\\mscorsvw\.exe$'
  condition: selection and not filter_hosts
falsepositives:
  - Administration and backup tools that embed the PowerShell runtime; add them
    to the host filter.
level: high
rustinel:
  telemetry:
    - image_load
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "filter_hosts"
      guidance: "Add administration and backup tools that embed the PowerShell runtime to the host filter."
  negatives:
    - reason: "powershell.exe loading the runtime"
      fields:
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
        ImageLoaded: "C:\\Windows\\assembly\\NativeImages_v4.0.30319_64\\System.Management.Automation\\System.Management.Automation.ni.dll"
    - reason: "remoting host loading the runtime"
      fields:
        Image: "C:\\Windows\\System32\\wsmprovhost.exe"
        ImageLoaded: "C:\\Windows\\assembly\\GAC_MSIL\\System.Management.Automation\\System.Management.Automation.dll"
    - reason: "an unrelated library in a foreign process"
      fields:
        Image: "C:\\Windows\\System32\\notepad.exe"
        ImageLoaded: "C:\\Windows\\System32\\kernel32.dll"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_fsutil_usn_delete.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: USN Journal Deletion via fsutil
id: 596b49d3-561e-49d7-9538-f3115c1c8cfd
status: experimental
description: >
  Detects deletion of the NTFS USN change journal via fsutil, an anti-forensics
  step common to ransomware (LockBit and others) and hands-on-keyboard
  intrusions that removes a record of recent file-system activity.
references:
  - https://attack.mitre.org/techniques/T1070/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.defense-evasion
  - attack.t1070
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\fsutil.exe'
    CommandLine|contains|all:
      - 'usn'
      - 'deletejournal'
  condition: selection
falsepositives:
  - Near zero; occasionally disk-repair or imaging scripts.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_shadow_copy_deletion.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Volume Shadow Copy Deletion
id: 1e9b4d68-2c7a-4f93-8b15-6d0a2e4c1b04
status: experimental
description: >
  Detects deletion of volume shadow copies via vssadmin or WMI. This is a
  common anti-recovery step performed by ransomware immediately before or
  during encryption. Boot recovery and backup-catalog tampering through
  bcdedit or wbadmin is covered by the dedicated recovery-tampering rule.
references:
  - https://attack.mitre.org/techniques/T1490/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.impact
  - attack.t1490
logsource:
  category: process_creation
  product: windows
detection:
  selection_vss:
    Image|endswith: '\vssadmin.exe'
    CommandLine|contains|all:
      - 'delete'
      - 'shadows'
  selection_wmic:
    Image|endswith: '\wmic.exe'
    CommandLine|contains|all:
      - 'shadowcopy'
      - 'delete'
  condition: selection_vss or selection_wmic
falsepositives:
  - Backup software maintenance during scheduled windows.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/registry_event_win_wdigest_cleartext_credentials.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: WDigest Cleartext Credential Caching Enabled
id: b4d8f0c5-3a92-4e67-9d1b-7c3e2f5a0d23
status: experimental
description: >
  Detects the WDigest UseLogonCredential value being set to a non-zero value,
  which forces LSASS to cache plaintext credentials in memory for later
  harvesting. A common credential-access preparation step.
  Note: Rustinel sets TargetObject to the key path plus the value name
  (key\value) and Details to the written value data, so the rule matches the
  exact value path and ignores writes that set it back to 0 (the secure default).
references:
  - https://attack.mitre.org/techniques/T1003/001/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.credential-access
  - attack.t1003.001
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|endswith: '\Control\SecurityProviders\WDigest\UseLogonCredential'
  filter_disabled:
    Details: 'DWORD (0x00000000)'
  condition: selection and not filter_disabled
falsepositives:
  - Rare legacy applications that require WDigest; investigate any occurrence.
level: high
rustinel:
  telemetry:
    - registry_set
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/application_win_audit_cve.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Windows CVE Exploitation Attempt Audited
id: 6c7fb86b-bb5e-4de0-a414-e4865717f926
status: experimental
description: >
  Detects an Application log event from the `Microsoft-Windows-Audit-CVE`
  provider (event 1). Windows writes it when it detects an attempt to exploit a
  specific, already-patched vulnerability (for example CVE-2020-0601 certificate
  spoofing), with the CVE identifier in `Data`. The provider only logs real
  exploit attempts, so any event is worth investigating. Requires the patch that
  introduced the audit for the CVE to be installed.
references:
  - https://attack.mitre.org/techniques/T1068/
  - https://msrc.microsoft.com/update-guide
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.privilege-escalation
  - attack.t1068
logsource:
  product: windows
  service: application
detection:
  selection:
    EventID: 1
    Provider_Name:
      - 'Microsoft-Windows-Audit-CVE'
      - 'Audit-CVE'
  condition: selection
falsepositives:
  - Vulnerability scanners and exploit-test tooling run against the host.
level: high
rustinel:
  telemetry:
    - application
  expected_false_positive_level: low
  test_status: manual
  test_reason: >
    The event is written only when a patched CVE is actually exploited, which
    cannot be reproduced safely on a hosted runner. Logic is covered by unit
    fixtures in tests/tools.
  tuning:
    - surface: "Provider_Name"
      guidance: "The provider list is the whole signal; do not widen it to other Application providers."
    - surface: "Data"
      guidance: "Filter by CVE identifier only for a vulnerability your scanner is known to probe."
  negatives:
    - reason: "application crash"
      fields:
        EventID: "1000"
        Provider_Name: "Application Error"
    - reason: "installer event with a low event ID"
      fields:
        EventID: "1"
        Provider_Name: "MsiInstaller"
    - reason: "Audit-CVE provider but a different event ID"
      fields:
        EventID: "1001"
        Provider_Name: "Microsoft-Windows-Audit-CVE"
    - reason: "Windows Error Reporting"
      fields:
        EventID: "1001"
        Provider_Name: "Windows Error Reporting"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_eventlog_clear.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Windows Event Log Cleared via Command Line
id: 5e8b1d44-9c2a-4f67-8d03-7b1a6e3c9d08
status: experimental
description: >
  Detects clearing of Windows event logs from a process command line:
  wevtutil.exe with the cl / clear-log verb, or powershell.exe / pwsh.exe
  invoked with Clear-EventLog or the ClearEventLog method on its command line.
  Adversaries clear logs to destroy evidence and hinder incident response.
  This is process-creation telemetry only; clearing performed from inside a
  script file or an already running PowerShell session is not visible here
  and needs ScriptBlock logging.
references:
  - https://attack.mitre.org/techniques/T1070/001/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1070.001
logsource:
  category: process_creation
  product: windows
detection:
  selection_wevtutil:
    - Image|endswith: '\wevtutil.exe'
    - OriginalFileName: 'wevtutil.exe'
  selection_wevtutil_verb:
    # cl / clear-log as a whole argument, so log names and paths that merely
    # contain "cl" do not match.
    CommandLine|re: '(?i)\s(cl|clear-log)(\s|$)'
  selection_ps_host:
    - Image|endswith:
        - '\powershell.exe'
        - '\pwsh.exe'
    - OriginalFileName:
        - 'PowerShell.EXE'
        - 'pwsh.dll'
  selection_ps_clear:
    CommandLine|contains:
      - 'Clear-EventLog'
      - '.ClearEventLog('
  condition: (selection_wevtutil and selection_wevtutil_verb) or (selection_ps_host and selection_ps_clear)
falsepositives:
  - Authorized log rotation or maintenance tooling.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/wmi_event_win_susp_subscription.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: WMI Event Subscription Persistence
id: d6adbfee-548b-4def-9e49-8e6940251957
status: experimental
description: >
  Detects creation of a WMI event subscription — an __EventFilter, a
  CommandLineEventConsumer / ActiveScriptEventConsumer, or the
  __FilterToConsumerBinding that ties them together. This is a classic fileless
  persistence mechanism that survives reboot and is invisible to file- and
  registry-focused rules.
  Note: Rustinel surfaces the WMI operation and touched class in the Operation
  field, so the rule keys on the persistence-related consumer/filter classes
  there rather than on a specific EventType shape.
references:
  - https://attack.mitre.org/techniques/T1546/003/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1546.003
logsource:
  category: wmi_event
  product: windows
detection:
  selection:
    Operation|contains:
      - 'CommandLineEventConsumer'
      - 'ActiveScriptEventConsumer'
      - '__EventFilter'
      - '__FilterToConsumerBinding'
  condition: selection
falsepositives:
  - SCCM and some enterprise monitoring agents create legitimate subscriptions;
    filter Operation values for the known-good consumer names on those hosts.
level: high
rustinel:
  telemetry:
    - wmi_event
  expected_false_positive_level: low
  test_status: atomic
  test_reason: >
    Gating. The atomic registers and removes a complete, inert subscription and
    the rule fires on it, which settles the open question: the WMI-Activity trace
    events the engine already subscribes to do carry the consumer class name in
    Operation. Collecting 5857-5861 (Karib0u/rustinel#481) would make this a
    direct match on the permanent-subscription events rather than on trace text,
    but it is no longer a prerequisite for the rule to work.
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/wmi_win_permanent_consumer_binding.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: WMI Permanent Event Consumer Bound (5861)
id: e3136f60-ae86-4333-9ea5-64e4664a0bb1
status: experimental
description: >
  Detects WMI-Activity Operational event 5861, which reports a new permanent
  filter-to-consumer binding, where the consumer is a CommandLineEventConsumer
  or ActiveScriptEventConsumer. Those consumers run a command or script whenever
  the filter fires and are a stealthy, fileless persistence mechanism. This is
  the Operational-log view of the binding, complementing the subscription rule
  that watches WMI operations. The sensor sees new bindings only; bindings that
  existed before it started are not enumerated.
references:
  - https://attack.mitre.org/techniques/T1546/003/
  - https://learn.microsoft.com/en-us/windows/win32/wmisdk/receiving-a-wmi-event
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1546.003
logsource:
  product: windows
  service: wmi
detection:
  selection:
    EventID: 5861
    ConsumerClass:
      - 'CommandLineEventConsumer'
      - 'ActiveScriptEventConsumer'
  condition: selection
falsepositives:
  - Rare management software that registers permanent WMI subscriptions.
level: high
rustinel:
  telemetry:
    - wmi_event
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "ConsumerClass"
      guidance: "Add a class only for a consumer type that can run code."
    - surface: "ConsumerName"
      guidance: "Filter the named subscription of approved management software."
  negatives:
    - reason: "event-log consumer"
      fields:
        EventID: "5861"
        ConsumerClass: "NTEventLogEventConsumer"
    - reason: "SMTP consumer"
      fields:
        EventID: "5861"
        ConsumerClass: "SMTPEventConsumer"
    - reason: "WMI activity record, not a binding"
      fields:
        EventID: "5857"
        ConsumerClass: "CommandLineEventConsumer"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/registry_delete_win_susp_amsi_provider_removed.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: AMSI Provider Registration Removed
id: 35866351-9855-465f-9927-d10eef7c8aea
status: experimental
description: >
  Detects deletion of a registry key or value under
  HKLM\SOFTWARE\Microsoft\AMSI\Providers. Each subkey is a CLSID that registers
  an Antimalware Scan Interface provider (Microsoft Defender or a third-party
  AV); removing it makes the host stop sending script and memory content to
  that engine, so later PowerShell, VBScript or .NET payloads go unscanned. The
  removal only takes effect for processes started afterwards, which is why
  attackers do it early.
  Rustinel reports the removal on the registry_delete channel with TargetObject
  set to the deleted key path (or key path plus value name for a value).
references:
  - https://attack.mitre.org/techniques/T1562/001/
  - https://learn.microsoft.com/en-us/windows/win32/amsi/dev-audience
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  category: registry_delete
  product: windows
detection:
  selection:
    TargetObject|contains: '\Microsoft\AMSI\Providers\'
  condition: selection
falsepositives:
  - Uninstalling or replacing an endpoint security product removes its AMSI
    provider; filter the CLSID of the product being retired, or the installer
    Image, as tuning.
level: medium
rustinel:
  telemetry:
    - registry_delete
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "TargetObject"
      guidance: "Filter the CLSID of the security product being retired."
    - surface: "Image"
      guidance: "Filter the installer image that replaces an endpoint security product."
  negatives:
    - reason: "uninstalling an unrelated product"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\{ABC}"
        Image: "C:\\Windows\\System32\\msiexec.exe"
    - reason: "sibling AMSI settings key"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Microsoft\\AMSI\\Settings\\x"
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    - reason: "vendor key"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Vendor\\Key"
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_bitsadmin_download.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: BITS Job Download via bitsadmin
id: d97177dd-c74f-465e-96c1-194cc1dd681d
status: experimental
description: >
  Detects bitsadmin.exe starting a direct transfer (/transfer) or adding a file
  (/addfile) whose source is a remote http, https or ftp URL. BITS is a
  long-lived ingress-tool-transfer LOLBin that survives reboots and runs
  outside the requesting process; pairs with the certutil hunting rule to
  cover the two most common download LOLBins. Job management without a remote
  source (/create, /list, /resume, /complete, /cancel) does not match.
references:
  - https://attack.mitre.org/techniques/T1197/
  - https://attack.mitre.org/techniques/T1105/
  - https://lolbas-project.github.io/lolbas/Binaries/Bitsadmin/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.command-and-control
  - attack.t1197
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection_tool:
    - Image|endswith: '\bitsadmin.exe'
    - OriginalFileName: 'bitsadmin.exe'
  selection_transfer:
    CommandLine|contains|windash:
      - ' -transfer '
      - ' -addfile '
  selection_remote_source:
    CommandLine|re: '(?i)\s(https?|ftp)://'
  condition: selection_tool and selection_transfer and selection_remote_source
falsepositives:
  - Some legacy deployment scripts still use bitsadmin for downloads.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude legacy deployment scripts that still use bitsadmin for downloads."
    - surface: "CommandLine"
      guidance: "Allowlist the internal distribution hosts by URL prefix."
  negatives:
    - reason: "monitoring a job"
      fields:
        Image: "C:\\Windows\\System32\\bitsadmin.exe"
        CommandLine: "bitsadmin.exe /monitor"
    - reason: "job metadata"
      fields:
        Image: "C:\\Windows\\System32\\bitsadmin.exe"
        CommandLine: "bitsadmin.exe /info job1 /verbose"
    - reason: "transfer between local paths"
      fields:
        Image: "C:\\Windows\\System32\\bitsadmin.exe"
        CommandLine: "bitsadmin.exe /transfer job1 C:\\src.bin C:\\dst.bin"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/dns_query_win_susp_tunnel_service.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: DNS Query to Tunnel Service
id: c2f19723-1801-48d4-a45f-c47f2f9d41b5
status: experimental
description: >
  Detects a DNS lookup for a public tunnelling or reverse-proxy service (ngrok,
  Cloudflare quick tunnels, serveo, localtunnel, pinggy, bore). These services
  publish an internal host or a reverse shell under a throwaway public name and
  are a common way to expose C2, exfiltrate data or reach a foothold through a
  firewall. The query shows the name was resolved, not that traffic followed;
  developers legitimately use these services, so scope the rule to hosts where
  that is not expected.
references:
  - https://attack.mitre.org/techniques/T1572/
  - https://attack.mitre.org/techniques/T1090/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.command-and-control
  - attack.t1572
  - attack.t1090
logsource:
  category: dns_query
  product: windows
detection:
  selection:
    QueryName|endswith:
      - '.ngrok.io'
      - '.ngrok.app'
      - '.ngrok.dev'
      - '.ngrok-free.app'
      - '.ngrok-free.dev'
      - '.trycloudflare.com'
      - '.serveo.net'
      - '.loca.lt'
      - '.pinggy.io'
      - '.pinggy.link'
      - '.bore.pub'
  condition: selection
falsepositives:
  - Developers and QA staff exposing local services for demos or webhooks. Add
    an Image or host filter for the teams that do.
level: medium
rustinel:
  telemetry:
    - dns_query
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude the developer tooling (an ngrok or cloudflared client) on hosts where exposing local services is approved."
    - surface: "QueryName"
      guidance: "Drop a vendor-owned tunnel domain only when the organisation runs its own account on that service."
  negatives:
    - reason: "ordinary developer site"
      fields:
        QueryName: "api.github.com"
        Image: "C:\\Windows\\System32\\curl.exe"
    - reason: "the tunnel vendor's marketing site, not a tunnel host"
      fields:
        QueryName: "ngrok.com"
        Image: "C:\\Windows\\System32\\curl.exe"
    - reason: "lookalike suffix that is not a subdomain"
      fields:
        QueryName: "notngrok.io"
        Image: "C:\\Windows\\System32\\curl.exe"
    - reason: "another quick-tunnel brand's docs host"
      fields:
        QueryName: "docs.pinggy.com"
        Image: "C:\\Windows\\System32\\curl.exe"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/file_event_win_startup_folder_drop.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: File Dropped in Startup Folder
id: 59bbd501-1c61-45c9-940d-9465cabd36c4
status: experimental
description: >
  Detects a file being written into a Start Menu Startup folder, the file-based
  half of autorun persistence (the registry Run-key half is covered separately).
  This accounts for roughly half of commodity-malware persistence.
references:
  - https://attack.mitre.org/techniques/T1547/001/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.persistence
  - attack.t1547.001
logsource:
  category: file_event
  product: windows
detection:
  selection:
    TargetFilename|contains: '\Start Menu\Programs\StartUp\'
  filter_ini:
    TargetFilename|endswith: '.ini'
  filter_installer:
    Image|re:
      - '(?i)^[a-z]:\\windows\\(system32|syswow64)\\msiexec\.exe$'
      - '(?i)^[a-z]:\\windows\\servicing\\trustedinstaller\.exe$'
  condition: selection and not (filter_ini or filter_installer)
falsepositives:
  - Legitimate installers register startup entries; the installer image filter is
    the tuning surface.
level: medium
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "filter_installer"
      guidance: "Add the installer images your estate uses to register startup entries."
    - surface: "TargetFilename"
      guidance: "Per-user StartUp folders are the common developer case; scope to servers if volume is high."
  negatives:
    - reason: "MSI installer registering an entry"
      fields:
        Image: "C:\\Windows\\System32\\msiexec.exe"
        TargetFilename: "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\vendor.lnk"
    - reason: "desktop.ini folder metadata"
      fields:
        Image: "C:\\Windows\\explorer.exe"
        TargetFilename: "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\desktop.ini"
    - reason: "a shortcut in a normal Start Menu folder"
      fields:
        Image: "C:\\Windows\\explorer.exe"
        TargetFilename: "C:\\Users\\alice\\AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Accessories\\tool.lnk"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_local_admin_account_added.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Local Account Created or Added to Administrators
id: 6f0d2a91-3b7c-4e58-9a16-8c4e1d7b2a09
status: experimental
description: >
  Detects creation of a local account or addition of an account to a privileged
  local group via net.exe / net1.exe. Used by adversaries to establish
  persistence and escalate access.
references:
  - https://attack.mitre.org/techniques/T1136/001/
  - https://attack.mitre.org/techniques/T1098/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.persistence
  - attack.t1136.001
  - attack.t1098
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith:
      - '\net.exe'
      - '\net1.exe'
  selection_useradd:
    # `net user <name> ... /add`: `user` is the subcommand, so a group name that
    # merely contains it (`net localgroup "Remote Desktop Users" bob /add`) does
    # not match.
    CommandLine|re: '(?i)\suser\s+(\S+\s+)*?/add(\s|$)'
  selection_groupadd:
    CommandLine|contains|all:
      - 'localgroup'
      - '/add'
    CommandLine|contains:
      - 'administrators'
      - 'administrateurs'
  condition: selection_img and (selection_useradd or selection_groupadd)
falsepositives:
  - Legitimate provisioning, onboarding and IT administration scripts.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude onboarding and provisioning scripts that create local accounts."
    - surface: "CommandLine"
      guidance: "Filter the service account names your tooling creates."
  negatives:
    - reason: "listing local accounts"
      fields:
        Image: "C:\\Windows\\System32\\net.exe"
        CommandLine: "net.exe user"
    - reason: "listing the Administrators group"
      fields:
        Image: "C:\\Windows\\System32\\net.exe"
        CommandLine: "net.exe localgroup administrators"
    - reason: "adding a user to a non-admin group"
      fields:
        Image: "C:\\Windows\\System32\\net.exe"
        CommandLine: "net.exe localgroup \"Remote Desktop Users\" bob /add"
    - reason: "shell echoing the command"
      fields:
        Image: "C:\\Windows\\System32\\cmd.exe"
        CommandLine: "cmd.exe /c echo net user bob /add"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_privileged_group_member_added.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Member Added to Privileged Group
id: 859d9985-7720-42b1-a557-c1f6f8972642
status: experimental
description: >
  Detects a member added to a privileged group in the Security log: the local
  Administrators group (4732, group SID S-1-5-32-544) or the Domain Admins,
  Schema Admins or Enterprise Admins groups (4728 or 4756, group SID ending in
  -512, -518 or -519). Adding an account to an administrative group is a common
  privilege-escalation and persistence step. The match is on the group SID, so it
  holds on localized Windows. Requires the "Security Group Management" audit
  subcategory (on by default for success).
references:
  - https://attack.mitre.org/techniques/T1098/
  - https://attack.mitre.org/techniques/T1136/001/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4732
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1098
  - attack.t1136.001
logsource:
  product: windows
  service: security
detection:
  selection_local:
    EventID: 4732
    TargetSid: 'S-1-5-32-544'
  selection_domain:
    EventID:
      - 4728
      - 4756
    TargetSid|re: '^S-1-5-21-[0-9-]+-(512|518|519)$'
  condition: selection_local or selection_domain
falsepositives:
  - Legitimate administration and onboarding; filter on SubjectUserName for
    approved provisioning accounts.
level: medium
rustinel:
  telemetry:
    - security
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "SubjectUserName"
      guidance: "Filter approved provisioning accounts."
    - surface: "TargetSid"
      guidance: "Extend the SID patterns only for another group you treat as privileged."
  negatives:
    - reason: "added to local Users"
      fields:
        EventID: "4732"
        TargetSid: "S-1-5-32-545"
    - reason: "added to a custom domain group"
      fields:
        EventID: "4728"
        TargetSid: "S-1-5-21-1111111111-2222222222-3333333333-1105"
    - reason: "added to Domain Users"
      fields:
        EventID: "4756"
        TargetSid: "S-1-5-21-1111111111-2222222222-3333333333-513"
    - reason: "removed from Domain Admins"
      fields:
        EventID: "4729"
        TargetSid: "S-1-5-21-1111111111-2222222222-3333333333-512"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/windefend_win_exclusion_added.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Microsoft Defender Exclusion Added
id: efac4650-a3aa-4dd9-9f6f-679bfcf14c16
status: experimental
description: >
  Detects Microsoft Defender Operational event 5007 where a scan exclusion was
  added or changed: the new value is under the `Exclusions\\Paths`,
  `Extensions`, `Processes` or `IpAddresses` configuration key. Attackers add an
  exclusion for their staging directory or tool so it is never scanned. Fires
  however the exclusion was written (Add-MpPreference, registry, Group Policy,
  WMI). Requires the Defender Operational channel to be enabled.
references:
  - https://attack.mitre.org/techniques/T1562/001/
  - https://learn.microsoft.com/en-us/defender-endpoint/configure-exclusions-microsoft-defender-antivirus
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  product: windows
  service: windefend
detection:
  selection:
    EventID: 5007
    NewValue|re: '(?i)\\Exclusions\\(Paths|Extensions|Processes|IpAddresses)\\'
  condition: selection
falsepositives:
  - Administrators or endpoint-management policy adding vetted exclusions;
    filter on the excluded value for known software.
level: medium
rustinel:
  telemetry:
    - windefend
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "NewValue"
      guidance: "Filter the excluded value of vetted software."
    - surface: "EventID"
      guidance: "Only 5007 with an Exclusions path matches."
  negatives:
    - reason: "scan schedule changed"
      fields:
        EventID: "5007"
        NewValue: "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Scan\\ScheduleDay = 0x0"
    - reason: "signature update interval changed"
      fields:
        EventID: "5007"
        NewValue: "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Signature Updates\\SignatureUpdateInterval = 0x8"
    - reason: "exclusion path in a different event ID"
      fields:
        EventID: "5000"
        NewValue: "HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\Exclusions\\Paths\\C:\\Tools = 0x0"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_mshta_remote_execution.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Mshta Remote or Inline Script Execution
id: 3c6f9b22-7e1a-4d85-9c0b-2a8d4e6f1b07
status: experimental
description: >
  Detects mshta.exe executing remote HTA content or inline script protocols
  (javascript:/vbscript:), a living-off-the-land proxy-execution technique.
references:
  - https://attack.mitre.org/techniques/T1218/005/
  - https://lolbas-project.github.io/lolbas/Binaries/Mshta/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.defense-evasion
  - attack.t1218.005
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\mshta.exe'
  selection_payload:
    CommandLine|contains:
      - 'http://'
      - 'https://'
      - 'javascript:'
      - 'vbscript:'
  condition: selection_img and selection_payload
falsepositives:
  - Legacy intranet line-of-business HTA applications.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_netsh_portproxy.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Netsh Port-Proxy Tunnel Configuration
id: 6c46cc68-2e66-4834-b058-0a2cfd115409
status: experimental
description: >
  Detects configuration of a netsh interface portproxy rule, a built-in
  port-forwarding / pivot mechanism used for lateral movement and to expose
  internal services. Documented against domain controllers in numerous
  intrusions, including Volt Typhoon-style living-off-the-land tradecraft.
references:
  - https://attack.mitre.org/techniques/T1090/001/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.command-and-control
  - attack.lateral-movement
  - attack.t1090.001
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\netsh.exe'
    CommandLine|contains|all:
      - 'interface'
      - 'portproxy'
      - 'add'
  condition: selection
falsepositives:
  - Rare legitimate port-forwarding setups by administrators.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude the administration tooling that configures port forwarding on gateway hosts."
  negatives:
    - reason: "showing port proxies"
      fields:
        Image: "C:\\Windows\\System32\\netsh.exe"
        CommandLine: "netsh.exe interface portproxy show all"
    - reason: "showing IP addresses"
      fields:
        Image: "C:\\Windows\\System32\\netsh.exe"
        CommandLine: "netsh.exe interface ip show addresses"
    - reason: "adding a firewall rule"
      fields:
        Image: "C:\\Windows\\System32\\netsh.exe"
        CommandLine: "netsh.exe advfirewall firewall add rule name=x dir=in action=allow"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/net_connection_win_susp_lolbin_outbound.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Outbound Connection from Script or LOLBin Host
id: 717396f6-aff0-49b0-b8f3-53568e276d5c
status: experimental
description: >
  Detects an outbound connection initiated by a scripting or LOLBin host
  (rundll32, mshta, regsvr32, certutil, wscript, cscript) to a public address.
  This behavioral net catches network use by these binaries regardless of
  command line, complementing the process-creation rules for the same tools
  and defeating command-line obfuscation. Requires Initiated=true so inbound
  connections cannot match. The event proves only that the process opened a
  connection; it does not prove the protocol, a successful connect, any data
  transfer, or command and control (Windows reports connection attempts from
  the kernel network provider, including ones that later fail). The event has
  no parent or command line, so lineage context is unavailable. Add internal
  proxy ranges to the non-public filter as needed.
references:
  - https://attack.mitre.org/techniques/T1218/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.defense-evasion
  - attack.t1218
logsource:
  category: network_connection
  product: windows
detection:
  selection:
    Initiated: 'true'
    Image|endswith:
      - '\rundll32.exe'
      - '\mshta.exe'
      - '\regsvr32.exe'
      - '\certutil.exe'
      - '\wscript.exe'
      - '\cscript.exe'
  filter_nonpublic:
    DestinationIp|cidr:
      - '0.0.0.0/8'
      - '10.0.0.0/8'
      - '100.64.0.0/10'
      - '127.0.0.0/8'
      - '169.254.0.0/16'
      - '172.16.0.0/12'
      - '192.0.0.0/24'
      - '192.0.2.0/24'
      - '192.168.0.0/16'
      - '198.18.0.0/15'
      - '198.51.100.0/24'
      - '203.0.113.0/24'
      - '224.0.0.0/4'
      - '240.0.0.0/4'
      - '::/128'
      - '::1/128'
      - '::ffff:0.0.0.0/104'
      - '::ffff:10.0.0.0/104'
      - '::ffff:127.0.0.0/104'
      - '::ffff:169.254.0.0/112'
      - '::ffff:172.16.0.0/108'
      - '::ffff:192.168.0.0/112'
      - '100::/64'
      - '2001:db8::/32'
      - 'fc00::/7'
      - 'fe80::/10'
      - 'ff00::/8'
  condition: selection and not filter_nonpublic
falsepositives:
  - Environments where these binaries reach an internet-facing internal proxy;
    add the proxy CIDR to the filter.
level: medium
rustinel:
  telemetry:
    - network_connection
  expected_false_positive_level: medium
  test_status: manual
  test_reason: >
    Blocked on Rustinel 1.9.1 / hosted Windows runners (2026-10-08): the atomic
    makes certutil.exe connect to public 1.1.1.1 and 8.8.8.8 (TCP reachable,
    HTTP 404 returned) yet no alert is raised, so the Kernel-Network connect
    event does not reach this rule on that path. The case runs as an allowed
    failure (windows_lolbin_outbound_connect) and is not counted as tested.
    Initiated, IPv4/IPv6 range handling and benign negatives are covered offline
    by tests/replay/network_connection.py.
  tuning:
    - surface: "filter_nonpublic"
      guidance: "Add the CIDR of an internet-facing internal proxy these binaries legitimately reach."
  negatives:
    - reason: "rundll32 to a private address"
      fields:
        Image: "C:\\Windows\\System32\\rundll32.exe"
        DestinationIp: "10.1.2.3"
        DestinationPort: "443"
        Initiated: true
    - reason: "mshta inbound, not initiated"
      fields:
        Image: "C:\\Windows\\System32\\mshta.exe"
        DestinationIp: "8.8.8.8"
        DestinationPort: "443"
        Initiated: false
    - reason: "a browser to a public address"
      fields:
        Image: "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe"
        DestinationIp: "8.8.8.8"
        DestinationPort: "443"
        Initiated: true
    - reason: "certutil to a documentation-range address"
      fields:
        Image: "C:\\Windows\\System32\\certutil.exe"
        DestinationIp: "203.0.113.5"
        DestinationPort: "80"
        Initiated: true
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/ps_classic_start_win_powershell_v2_downgrade.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: PowerShell Engine Started as Version 2 (Downgrade)
id: 4d591fa3-1112-4336-8bed-64e3b04b6619
status: experimental
description: >
  Detects the classic PowerShell engine starting (event 400) as version 2.0.
  PowerShell 2.0 has no AMSI, Script Block Logging or Constrained Language Mode,
  so attackers run `powershell -Version 2` to bypass them. Version 2 should not
  start on a modern host; enable it only for legacy tooling. Requires no extra
  host policy. Event 400 is also written when version 2 starts through a host
  that hosts the 2.0 runtime.
references:
  - https://attack.mitre.org/techniques/T1059/001/
  - https://attack.mitre.org/techniques/T1562/001/
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.execution
  - attack.t1059.001
  - attack.t1562.001
logsource:
  category: ps_classic_start
  product: windows
detection:
  selection:
    Data|contains: 'EngineVersion=2.0'
  condition: selection
falsepositives:
  - Legacy management tooling that still requires the PowerShell 2.0 engine.
level: medium
rustinel:
  telemetry:
    - ps_classic_start
  expected_false_positive_level: low
  test_status: manual
  test_reason: >
    PowerShell 2.0 needs the optional Windows feature and .NET 3.5, which hosted
    runners do not ship. Logic is covered by unit fixtures in tests/tools.
  tuning:
    - surface: "Data"
      guidance: "Filter by HostName or HostApplication only for legacy tooling that still needs the 2.0 engine."
    - surface: "selection"
      guidance: "Keep the match on EngineVersion; HostVersion alone also appears for hosts that load the 5.1 engine."
  negatives:
    - reason: "Windows 10 engine start"
      fields:
        Data: "NewEngineState=Available\n\tPreviousEngineState=None\n\tSequenceNumber=13\n\tHostName=ConsoleHost\n\tHostVersion=5.1.19041.4170\n\tHostId=0\n\tEngineVersion=5.1.19041.4170\n\tRunspaceId=0\n\tPipelineId=\n\tCommandName=\n\tCommandType=\n\tScriptName=\n\tCommandPath=\n\tCommandLine="
    - reason: "Windows 11 engine start"
      fields:
        Data: "NewEngineState=Available\n\tPreviousEngineState=None\n\tSequenceNumber=13\n\tHostName=ConsoleHost\n\tHostVersion=5.1.22621.2506\n\tHostId=0\n\tEngineVersion=5.1.22621.2506\n\tRunspaceId=0\n\tPipelineId=\n\tCommandName=\n\tCommandType=\n\tScriptName=\n\tCommandPath=\n\tCommandLine="
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/file_delete_win_susp_prefetch_evtx_deleted.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Prefetch or Event Log File Deleted
id: 127db158-346f-4244-b2ad-1522e7c3c2a1
status: experimental
description: >
  Detects deletion of a Windows Prefetch file (.pf under C:\Windows\Prefetch) or
  of an event log file (.evtx under System32\winevt\Logs). Prefetch records which
  programs ran and when, and the .evtx files hold the audit trail, so removing
  either is a file-based form of indicator removal that leaves no
  event-log-cleared event. The operating system trims old Prefetch files itself
  from the System process and the Event Log service rotates archives; both are
  excluded so a user-mode process performing the delete stands out.
references:
  - https://attack.mitre.org/techniques/T1070/004/
  - https://attack.mitre.org/techniques/T1070/001/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1070.004
  - attack.t1070.001
logsource:
  category: file_delete
  product: windows
detection:
  selection_prefetch:
    TargetFilename|contains: '\Windows\Prefetch\'
    TargetFilename|endswith: '.pf'
  selection_evtx:
    TargetFilename|contains: '\System32\winevt\Logs\'
    TargetFilename|endswith: '.evtx'
  filter_os:
    Image:
      - 'System'
      - 'C:\Windows\System32\svchost.exe'
  condition: (selection_prefetch or selection_evtx) and not filter_os
falsepositives:
  - Disk-cleanup and system-tuning tools that purge Prefetch (Disk Cleanup,
    CCleaner, some VDI image-prep scripts); filter their Image.
  - Archived event logs removed by log-management agents.
level: medium
rustinel:
  telemetry:
    - file_delete
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Filter the disk-cleanup, VDI image-prep or log-management tool that purges Prefetch or archived logs."
    - surface: "filter_os"
      guidance: "System and svchost are excluded because the OS trims Prefetch and rotates logs itself."
  negatives:
    - reason: "operating system trimming an old Prefetch file"
      fields:
        TargetFilename: "C:\\Windows\\Prefetch\\OLD.EXE-1A2B3C4D.pf"
        Image: "System"
    - reason: "Event Log service rotating an archive"
      fields:
        TargetFilename: "C:\\Windows\\System32\\winevt\\Logs\\Archive-Security-2026.evtx"
        Image: "C:\\Windows\\System32\\svchost.exe"
    - reason: "non-.pf file in the Prefetch folder"
      fields:
        TargetFilename: "C:\\Windows\\Prefetch\\Layout.ini"
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    - reason: ".pf file outside the Prefetch folder"
      fields:
        TargetFilename: "C:\\Users\\alice\\Desktop\\x.pf"
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    - reason: "backup copy of an event log with another extension"
      fields:
        TargetFilename: "C:\\Windows\\System32\\winevt\\Logs\\Security.evtx.bak"
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/registry_event_win_run_key_persistence.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Registry Run Key Persistence
id: a1b2c3d4-7e8f-4012-9a3b-4c5d6e7f0a10
status: experimental
description: >
  Detects creation or modification of autorun Run / RunOnce keys, a widely used
  persistence mechanism that survives reboot. Expected to fire on legitimate
  installers, so intended for the Advanced tier with tuning.
  Note: Rustinel sets TargetObject to the key path plus the value name
  (key\value), so the Run key paths are matched with a trailing separator and
  only write events (registry_set) can fire the rule. The written command is in
  Details.
references:
  - https://attack.mitre.org/techniques/T1547/001/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.t1547.001
logsource:
  category: registry_set
  product: windows
detection:
  selection:
    TargetObject|contains:
      - '\CurrentVersion\Run\'
      - '\CurrentVersion\RunOnce\'
      - '\CurrentVersion\RunServices\'
      - '\CurrentVersion\Policies\Explorer\Run\'
  condition: selection
falsepositives:
  - Software installers and legitimate startup applications.
level: medium
rustinel:
  telemetry:
    - registry_set
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude the installers and updaters that register startup entries; the rule does not read the writer by default."
    - surface: "TargetObject"
      guidance: "Scope HKCU Run keys on user workstations separately from HKLM on servers."
  negatives:
    - reason: "uninstall registration, not a startup key"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Uninstall\\Vendor App\\DisplayName"
        Details: "Vendor App"
    - reason: "Explorer run history"
      fields:
        TargetObject: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU\\a"
        Details: "cmd"
    - reason: "unrelated Explorer setting"
      fields:
        TargetObject: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\Advanced\\Hidden"
        Details: "DWORD (0x00000001)"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_rundll32_no_args.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Rundll32 Execution Without Standard Arguments
id: 9c8b7a6e-1d2f-4a3b-9c0d-2e3f4a5b6c71
status: test
description: >
  Detects rundll32.exe started with no arguments at all, the sacrificial
  process that Cobalt Strike and similar frameworks spawn and then inject into
  (spawnto). The command line has to end at the rundll32 image itself; a
  rundll32 invocation that names any DLL or entry point, with or without a .dll
  extension, is out of scope.
references:
  - https://attack.mitre.org/techniques/T1218/011/
author: rustinel-rules
date: 2026-06-03
modified: 2026-10-01
tags:
  - attack.defense-evasion
  - attack.t1218.011
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\rundll32.exe'
    # Nothing after the image: bare, path-qualified or quoted, with optional
    # trailing whitespace.
    CommandLine|re: '(?i)rundll32(\.exe)?"?\s*$'
  condition: selection
falsepositives:
  - Rare legitimate software starts a bare rundll32.exe; filter on ParentImage
    for the specific product.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Filter the parent of the specific product that starts a bare rundll32.exe."
  negatives:
    - reason: "rundll32 loading a control panel applet"
      fields:
        Image: "C:\\Windows\\System32\\rundll32.exe"
        CommandLine: "rundll32.exe shell32.dll,Control_RunDLL desk.cpl"
    - reason: "rundll32 opening a URL handler"
      fields:
        Image: "C:\\Windows\\System32\\rundll32.exe"
        CommandLine: "\"C:\\Windows\\System32\\rundll32.exe\" url.dll,FileProtocolHandler https://example.test"
    - reason: "rundll32 with a printer entry point"
      fields:
        Image: "C:\\Windows\\System32\\rundll32.exe"
        CommandLine: "rundll32.exe printui.dll,PrintUIEntry /?"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_schtasks_create.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Scheduled Task Creation via Schtasks
id: 4a596825-4674-4db3-b360-842435edf11a
status: experimental
description: >
  Detects scheduled task creation through schtasks.exe. Adversaries use
  scheduled tasks for persistence, execution and privilege escalation. This
  broader process-creation variant is intended for Advanced because legitimate
  administration and software deployment also create tasks.
references:
  - https://attack.mitre.org/techniques/T1053/005/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.execution
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1053.005
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    Image|endswith: '\schtasks.exe'
  selection_create:
    CommandLine|contains|windash:
      - ' /create'
      - ' -create'
  condition: selection_img and selection_create
falsepositives:
  - Software installation, endpoint management and legitimate administrative automation.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude software installers and endpoint-management agents that create tasks."
    - surface: "CommandLine"
      guidance: "Filter the task names your management tooling creates (/tn)."
  negatives:
    - reason: "querying tasks"
      fields:
        Image: "C:\\Windows\\System32\\schtasks.exe"
        CommandLine: "schtasks.exe /query /fo LIST"
    - reason: "running an existing task"
      fields:
        Image: "C:\\Windows\\System32\\schtasks.exe"
        CommandLine: "schtasks.exe /run /tn \\Vendor\\Update"
    - reason: "deleting a task"
      fields:
        Image: "C:\\Windows\\System32\\schtasks.exe"
        CommandLine: "schtasks.exe /delete /tn Old /f"
    - reason: "a shell mentioning the command"
      fields:
        Image: "C:\\Windows\\System32\\cmd.exe"
        CommandLine: "cmd.exe /c echo schtasks /create"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_audit_policy_disabled.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Windows Audit Policy Success or Failure Auditing Removed
id: 5a2fd413-6826-47af-8b6b-9e069058c807
status: experimental
description: >
  Detects Security event 4719 where success or failure auditing was removed from
  an audit subcategory (AuditPolicyChanges %%8448 "Success removed" or %%8450
  "Failure removed"). Attackers disable auditing, for example with
  "auditpol /set /subcategory:... /success:disable", so later activity leaves no
  Security events. Only changes that remove auditing match; added auditing does
  not. 4719 is written under the "Audit Policy Change" subcategory, which is
  enabled for success by default.
references:
  - https://attack.mitre.org/techniques/T1562/002/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4719
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1562.002
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4719
    AuditPolicyChanges|contains:
      - '%%8448'
      - '%%8450'
  condition: selection
falsepositives:
  - Administrators or GPO refreshes that deliberately retune the audit policy;
    filter on SubjectUserName for known management accounts.
level: medium
rustinel:
  telemetry:
    - security
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "SubjectUserName"
      guidance: "Filter the management account that applies group policy audit settings."
    - surface: "AuditPolicyChanges"
      guidance: "Only the removal codes %%8448 and %%8450 match; additions never alert."
  negatives:
    - reason: "auditing added for success"
      fields:
        EventID: "4719"
        AuditPolicyChanges: "%%8449"
    - reason: "auditing added for success and failure"
      fields:
        EventID: "4719"
        AuditPolicyChanges: "%%8449, %%8451"
    - reason: "different event ID with a removal code"
      fields:
        EventID: "4907"
        AuditPolicyChanges: "%%8448"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/registry_event_win_winlogon_helper.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Winlogon Helper DLL or Shell Modification
id: 52b94494-756b-40d7-af01-8d0c7d54a6cc
status: experimental
description: >
  Detects writes to the Winlogon Userinit, Shell, Notify or Taskman values,
  which run an attacker-chosen binary at logon. Complements the Run-key
  persistence rule with a different key in the same technique family; commonly
  abused by commodity stealers.
  Note: Rustinel sets TargetObject to the key path plus the value name
  (key\value) and Details to the written value data. Shell and Userinit are
  ignored when set to their Windows defaults (explorer.exe and
  C:\Windows\system32\userinit.exe,); any other value, and any Taskman or
  Notify write, matches.
references:
  - https://attack.mitre.org/techniques/T1547/004/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1547.004
logsource:
  category: registry_set
  product: windows
detection:
  selection_shell:
    TargetObject|endswith: '\Microsoft\Windows NT\CurrentVersion\Winlogon\Shell'
  selection_userinit:
    TargetObject|endswith: '\Microsoft\Windows NT\CurrentVersion\Winlogon\Userinit'
  selection_other:
    - TargetObject|endswith: '\Microsoft\Windows NT\CurrentVersion\Winlogon\Taskman'
    - TargetObject|contains: '\Microsoft\Windows NT\CurrentVersion\Winlogon\Notify\'
  filter_shell_default:
    Details: 'explorer.exe'
  filter_userinit_default:
    Details:
      - 'C:\Windows\system32\userinit.exe,'
      - 'C:\Windows\system32\userinit.exe'
  condition: >
    (selection_shell and not filter_shell_default)
    or (selection_userinit and not filter_userinit_default)
    or selection_other
falsepositives:
  - VDI and kiosk products legitimately replace the Shell value; tune per host.
level: medium
rustinel:
  telemetry:
    - registry_set
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "filter_shell_default"
      guidance: "Kiosk and VDI products replace the Shell value; add their value to the filter on those hosts."
    - surface: "filter_userinit_default"
      guidance: "Add other Userinit values your image sets, if any."
  negatives:
    - reason: "Shell set to the default"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Shell"
        Details: "explorer.exe"
    - reason: "Userinit set to the default"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\Userinit"
        Details: "C:\\Windows\\system32\\userinit.exe,"
    - reason: "an unrelated Winlogon value"
      fields:
        TargetObject: "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon\\DefaultUserName"
        Details: "alice"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_wmic_process_create.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: WMI Process Execution via WMIC
id: 2a3c3182-80b8-42d4-bd39-83c55582ef70
status: experimental
description: >
  Detects wmic.exe launching a process through the WMI process call create
  method. This living-off-the-land technique is used for local execution,
  lateral movement and post-exploitation automation. WMIC is deprecated and is
  not installed by default on current Windows 11 builds (it is an optional
  feature there), so this rule applies to hosts that still ship or have
  re-enabled wmic.exe: Windows 10, Windows Server, and older Windows 11.
references:
  - https://attack.mitre.org/techniques/T1047/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.execution
  - attack.lateral-movement
  - attack.t1047
logsource:
  category: process_creation
  product: windows
detection:
  selection_img:
    - Image|endswith: '\wmic.exe'
    - OriginalFileName: 'wmic.exe'
  selection_exec:
    # Ordered as WMIC requires: the process alias, then the call verb, then
    # the create method.
    CommandLine|re: '(?i)\sprocess\s+call\s+create(\s|$)'
  condition: selection_img and selection_exec
falsepositives:
  - Legacy systems-management scripts that still use WMIC for remote or local process launch.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude legacy systems-management scripts that still launch processes through WMIC."
    - surface: "CommandLine"
      guidance: "Filter the /node targets of your management servers."
  negatives:
    - reason: "reading OS information"
      fields:
        Image: "C:\\Windows\\System32\\wbem\\WMIC.exe"
        CommandLine: "wmic.exe os get caption"
    - reason: "listing processes"
      fields:
        Image: "C:\\Windows\\System32\\wbem\\WMIC.exe"
        CommandLine: "wmic.exe process list brief"
    - reason: "process query with a where clause"
      fields:
        Image: "C:\\Windows\\System32\\wbem\\WMIC.exe"
        CommandLine: "wmic.exe process where name=\"notepad.exe\" get processid"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_hunting_lolbin_certutil_download.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Certutil Used to Download Remote Content (Hunting)
id: 3e2d1c0b-5a4f-4938-8271-6a5b4c3d2e10
status: experimental
description: >
  Broad hunting lead for certutil.exe used with URL-cache / download flags to
  retrieve remote content - a living-off-the-land technique. Expected to be
  noisy in environments where certutil is used for legitimate certificate work.
references:
  - https://attack.mitre.org/techniques/T1105/
  - https://lolbas-project.github.io/lolbas/Binaries/Certutil/
author: rustinel-rules
date: 2026-06-03
tags:
  - attack.command-and-control
  - attack.t1105
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    Image|endswith: '\certutil.exe'
    CommandLine|contains:
      - 'urlcache'
      - 'verifyctl'
      - '-split'
  condition: selection
falsepositives:
  - Legitimate certificate management and software deployment workflows.
level: low
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: high
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/file_change_win_hunting_timestomp_script_host.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: File Timestamp Changed by Script Host
id: ad5acb04-ea4e-4d6d-9719-85042d2963b5
status: experimental
description: >
  Hunting lead for timestomping: a script host (PowerShell, pwsh, wscript,
  cscript, mshta) changing the creation time of an executable or script file.
  Attackers back-date dropped payloads to blend in with system files and defeat
  timeline analysis. File-time changes by ordinary software are common, so the
  rule is limited to script-host actors and executable or script targets, and is
  a lead for an analyst rather than a verdict.
  Rustinel does not populate CreationUtcTime or PreviousCreationUtcTime, so the
  old and new times cannot be compared here.
references:
  - https://attack.mitre.org/techniques/T1070/006/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1070.006
logsource:
  category: file_change
  product: windows
detection:
  selection_actor:
    Image|endswith:
      - '\powershell.exe'
      - '\pwsh.exe'
      - '\wscript.exe'
      - '\cscript.exe'
      - '\mshta.exe'
  selection_target:
    TargetFilename|endswith:
      - '.exe'
      - '.dll'
      - '.sys'
      - '.scr'
      - '.ps1'
      - '.bat'
      - '.cmd'
      - '.vbs'
      - '.js'
      - '.lnk'
  condition: selection_actor and selection_target
falsepositives:
  - Build and packaging scripts that normalise file times for reproducible
    builds.
  - Administration scripts that copy files and preserve source timestamps.
level: low
rustinel:
  telemetry:
    - file_change
  expected_false_positive_level: high
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_hunting_recon_commands.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Reconnaissance Command Burst (Hunting)
id: 4aae4b03-4807-428a-ac89-5c5f3cda65e4
status: experimental
description: >
  Hunting signal for the built-in discovery commands that open nearly every
  hands-on-keyboard intrusion — privilege, group and domain-trust enumeration.
  These strings are consistently top-ranked in Red Canary and DFIR Report data.
  Wrong for alerting (administrators and scripts run them too), ideal for triage
  context and pivoting.
references:
  - https://attack.mitre.org/techniques/T1033/
  - https://attack.mitre.org/techniques/T1482/
  - https://attack.mitre.org/techniques/T1069/002/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.discovery
  - attack.t1033
  - attack.t1482
  - attack.t1069.002
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains:
      - 'whoami /priv'
      - 'whoami /groups'
      - 'nltest /domain_trusts'
      - 'nltest /dclist'
      - 'net group "domain admins"'
      - 'net localgroup administrators'
  condition: selection
falsepositives:
  - Administrators and provisioning scripts run these routinely. Hunting only,
    never promote to a standing alert.
level: low
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: high
  test_status: atomic
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/proc_creation_win_susp_renamed_system_binary.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Renamed System Binary Execution
id: 5ffa485e-7667-4ecc-a17c-fc5f9068c0d4
status: experimental
description: >
  Detects a well-abused Windows system binary running under a different file
  name. The PE version resource (OriginalFileName) is baked in at build time and
  survives a copy or rename, so a process whose OriginalFileName is PowerShell,
  cmd, wscript, mshta, rundll32 or similar while its Image has another name is
  evading name-based detections (and often application control) with a renamed
  copy. Each pair is matched separately so a binary is only compared with the
  names it legitimately ships under.
  The level is low on purpose: Rustinel emits only the highest-severity rule per
  event, so a renamed binary that also trips a specific rule (a renamed netsh or
  bitsadmin) is reported by that rule, and this one covers the rest.
references:
  - https://attack.mitre.org/techniques/T1036/003/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.t1036.003
logsource:
  category: process_creation
  product: windows
detection:
  selection_powershell:
    OriginalFileName: 'PowerShell.EXE'
  ok_powershell:
    Image|endswith:
      - '\powershell.exe'
      - '\powershell_ise.exe'
  selection_cmd:
    OriginalFileName: 'Cmd.Exe'
  ok_cmd:
    Image|endswith: '\cmd.exe'
  selection_wscript:
    OriginalFileName: 'wscript.exe'
  ok_wscript:
    Image|endswith: '\wscript.exe'
  selection_cscript:
    OriginalFileName: 'cscript.exe'
  ok_cscript:
    Image|endswith: '\cscript.exe'
  selection_mshta:
    OriginalFileName: 'MSHTA.EXE'
  ok_mshta:
    Image|endswith: '\mshta.exe'
  selection_rundll32:
    OriginalFileName: 'RUNDLL32.EXE'
  ok_rundll32:
    Image|endswith: '\rundll32.exe'
  selection_regsvr32:
    OriginalFileName: 'REGSVR32.EXE'
  ok_regsvr32:
    Image|endswith: '\regsvr32.exe'
  selection_certutil:
    OriginalFileName: 'CertUtil.exe'
  ok_certutil:
    Image|endswith: '\certutil.exe'
  selection_bitsadmin:
    OriginalFileName: 'bitsadmin.exe'
  ok_bitsadmin:
    Image|endswith: '\bitsadmin.exe'
  selection_wmic:
    OriginalFileName: 'wmic.exe'
  ok_wmic:
    Image|endswith: '\wmic.exe'
  selection_msiexec:
    OriginalFileName: 'msiexec.exe'
  ok_msiexec:
    Image|endswith: '\msiexec.exe'
  selection_installutil:
    OriginalFileName: 'InstallUtil.exe'
  ok_installutil:
    Image|endswith: '\installutil.exe'
  selection_msbuild:
    OriginalFileName: 'MSBuild.exe'
  ok_msbuild:
    Image|endswith: '\msbuild.exe'
  condition: >
    (selection_powershell and not ok_powershell)
    or (selection_cmd and not ok_cmd)
    or (selection_wscript and not ok_wscript)
    or (selection_cscript and not ok_cscript)
    or (selection_mshta and not ok_mshta)
    or (selection_rundll32 and not ok_rundll32)
    or (selection_regsvr32 and not ok_regsvr32)
    or (selection_certutil and not ok_certutil)
    or (selection_bitsadmin and not ok_bitsadmin)
    or (selection_wmic and not ok_wmic)
    or (selection_msiexec and not ok_msiexec)
    or (selection_installutil and not ok_installutil)
    or (selection_msbuild and not ok_msbuild)
falsepositives:
  - Software that bundles a renamed copy of a system tool (some installers ship
    a private cmd.exe or msiexec.exe copy). Filter the Image path of the product.
  - Chocolatey and Scoop shims; they launch the real binary and keep its name.
level: low
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Filter the path of a product that ships a private renamed copy of a system tool."
    - surface: "OriginalFileName"
      guidance: "Add a pair only when a binary legitimately ships under a second name."
  negatives:
    - reason: "PowerShell under its own name"
      fields:
        OriginalFileName: "PowerShell.EXE"
        Image: "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    - reason: "cmd under its own name"
      fields:
        OriginalFileName: "Cmd.Exe"
        Image: "C:\\Windows\\System32\\cmd.exe"
    - reason: "32-bit rundll32"
      fields:
        OriginalFileName: "RUNDLL32.EXE"
        Image: "C:\\Windows\\SysWOW64\\rundll32.exe"
    - reason: "unrelated application"
      fields:
        OriginalFileName: "notepad.exe"
        Image: "C:\\Temp\\notes.exe"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/task_creation_win_hunting_scheduled_task_name.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Scheduled Task Registered With Generic System-Looking Name (Hunting)
id: ac8bc6a3-2d35-431b-97ac-2a430a83558b
status: experimental
description: >
  Detects a scheduled task registered (TaskScheduler event 106) in the task
  scheduler root folder with a generic, system-looking name such as "Updater",
  "WindowsUpdate" or "SystemCheck" and no vendor folder. Persistence tooling
  often names tasks to blend in this way. This is a low-confidence lead: the
  event carries only the task name and the registering user, never the task
  action (TaskContent is not populated on task_creation), so the rule cannot
  tell a benign updater from a malicious one. Pair with the Security 4698 rule
  "Scheduled Task Registered With Suspicious Action", which reads the action.
  Requires the Microsoft-Windows-TaskScheduler/Operational channel.
references:
  - https://attack.mitre.org/techniques/T1053/005/
  - https://github.com/Karib0u/rustinel/blob/v1.8.0/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.execution
  - attack.t1053.005
logsource:
  category: task_creation
  product: windows
detection:
  selection:
    TaskName|re: '(?i)^\\(windows|microsoft|system|office|chrome|google|adobe|java)?(update|updater|check|service|helper|sync|backup|monitor)[a-z0-9_-]{0,12}$'
  filter_system_account:
    UserName|endswith:
      - '\SYSTEM'
      - '\LOCAL SERVICE'
      - '\NETWORK SERVICE'
  condition: selection and not filter_system_account
falsepositives:
  - Software updaters that register a root-level task for the current user.
    Filter on TaskName for approved software.
level: low
rustinel:
  telemetry:
    - task_creation
  expected_false_positive_level: high
  test_status: manual
  test_reason: >
    The task_creation channel is not yet exercised by the atomic harness. The
    positive and negative cases are covered by tests/tools/test_powershell_rules.py.
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/windows/win_susp_xmrig_coinminer.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule win_susp_xmrig_coinminer
{
    meta:
        id = "yara-win-xmrig-coinminer"
        description = "Detects the presence of an XMRig-style cryptominer (Windows PE binaries) from at least two independent marker classes (identity, pool protocol, algorithm, public pool). A match shows miner software is on disk; it does not prove unauthorized or malicious use, so triage against approved mining before escalating."
        author = "rustinel-rules"
        date = "2026-07-09"
        reference = "https://attack.mitre.org/software/S0658/"
        software = "S0658"
        attack = "T1496"
        level = "low"
        severity = "low"
        os = "windows"
        telemetry = "file_scan"
        expected_false_positive_level = "low"
        test_status = "atomic"

    strings:
        // Software identity: the miner names itself.
        $id1 = "xmrig" ascii wide nocase
        $id2 = "donate-level" ascii nocase
        // Pool protocol.
        $proto1 = "stratum+tcp://" ascii nocase
        $proto2 = "stratum+ssl://" ascii nocase
        // Mining algorithm or coin.
        $algo1 = "randomx" ascii nocase
        $algo2 = "cryptonight" ascii nocase
        $algo3 = "monero" ascii nocase
        // Well-known public pools.
        $pool1 = "pool.minexmr" ascii nocase
        $pool2 = "supportxmr" ascii nocase

    condition:
        uint16(0) == 0x5A4D and filesize < 100MB and
        // Two independent marker classes; no single string is sufficient.
        (
            (any of ($id*) and any of ($proto*)) or
            (any of ($id*) and any of ($algo*)) or
            (any of ($proto*) and any of ($algo*)) or
            (any of ($pool*) and any of ($proto*))
        )
}
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/file_rename_win_ransomware_extension_base.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: File Renamed to Ransomware-Style Extension
id: 67826ffc-22c4-4418-a5c4-27da63f13306
status: experimental
description: >
  Base rule for the mass-rename correlation: a file renamed so that it ends in
  an extension typical of ransomware (.locked, .encrypted, .crypted, .crypt,
  .enc, .ransom, .lockbit, .wncry or a variant embedding one of those words).
  One match is ordinary (a user can name a file anything), so this rule is
  informational on its own; the correlation "Mass File Rename to Ransomware-Style
  Extension" is the detection. Both load together.
references:
  - https://attack.mitre.org/techniques/T1486/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.impact
  - attack.t1486
logsource:
  category: file_rename
  product: windows
detection:
  selection:
    TargetFilename|re: '(?i)\.([a-z0-9_-]*(locked|encrypted|crypted|ransom)[a-z0-9_-]*|crypt|enc|lockbit|wncry)$'
  condition: selection
falsepositives:
  - Encryption tools that rename output to .enc or .crypt (gpg, openssl wrappers,
    backup software); the correlation threshold keeps these quiet.
level: informational
rustinel:
  telemetry:
    - file_rename
  expected_false_positive_level: high
  test_status: manual
  test_reason: >
    Fires on every rename in the mass-rename atomic; the correlation rule's atomic
    exercises it and its negative proves ordinary extensions stay quiet.
  tuning:
    - surface: "Image"
      guidance: "Filter the backup or encryption tool that names its output with a covered extension; the correlation threshold is the main control."
    - surface: "TargetFilename"
      guidance: "The extension pattern is a regex; narrow it only after reviewing which names fire in the mass-rename rule."
  negatives:
    - reason: "rename to a backup extension"
      fields:
        TargetFilename: "C:\\Users\\alice\\Documents\\report.bak"
        Image: "C:\\Windows\\System32\\cmd.exe"
    - reason: "rename of an archive"
      fields:
        TargetFilename: "C:\\Users\\alice\\Documents\\archive.tar.gz"
        Image: "C:\\Windows\\System32\\cmd.exe"
    - reason: "extension that merely begins with enc"
      fields:
        TargetFilename: "C:\\Users\\alice\\Documents\\notes.encoding"
        Image: "C:\\Windows\\System32\\cmd.exe"
    - reason: "rename to a temp name"
      fields:
        TargetFilename: "C:\\Users\\alice\\Documents\\draft.tmp"
        Image: "C:\\Windows\\System32\\cmd.exe"
```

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

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/windows/security_win_hunting_user_account_created.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: User Account Created
id: 3feb077a-6922-4052-93b8-7b95156ca1e5
status: experimental
description: >
  Detects Security event 4720, a user account created. On its own this is routine
  administration, so it is a hunting lead and the base event for the "Account
  Created and Added to Privileged Group" correlation. Requires the "User Account
  Management" audit subcategory (on by default for success).
references:
  - https://attack.mitre.org/techniques/T1136/
  - https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/event-4720
  - https://github.com/Karib0u/rustinel/blob/v1.9.1/docs/windows-logging.md
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.persistence
  - attack.t1136.001
  - attack.t1136.002
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4720
  condition: selection
falsepositives:
  - Routine account provisioning.
level: informational
rustinel:
  telemetry:
    - security
  expected_false_positive_level: high
  test_status: atomic
```
