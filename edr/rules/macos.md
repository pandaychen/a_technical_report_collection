# Rustinel 规则库 · macOS（25 条）

> 来源：https://rustinel.io/rules/
> 保存日期：2026-11-13
> 归类：`edr/rules`

macOS 共 25 条：Sigma 24 条，YARA 1 条。High 8、Medium 15、Low 1、Informational 1。没有 Critical。

目录页原文：

> The official, curated library of open-source endpoint detections for Rustinel, **Sigma** rules, **YARA** rules and **IOC** sets for Windows, Linux and macOS, every one mapped to MITRE ATT&CK and ready to load into the engine.

页面标注：120 detections，71 ATT&CK techniques，8 curated packs，3 platforms。页脚为 v1.9.1、Apache 2.0。

本文件保存的是 [https://rustinel.io/rules/](https://rustinel.io/rules/) 目录页上该平台的全部条目，不是每条规则详情页里的 Sigma/YARA 源码。目录页没有单独的「使用场景」栏。每条分成三块：

- **页面原文**：目录页上的说明，不改写。
- **说明**：这段原文的中文。
- **使用场景**：只整理原文已经写明的攻击情形、命中条件、前置条件和缺口。原文没写的不补。

## 目录

1. [Browser Credential Store Targeted on a Command Line](#browser-credential-store-targeted-on-a-command-line) · Sigma · 高 · T1555.003
2. [Gatekeeper Globally Disabled via spctl](#gatekeeper-globally-disabled-via-spctl) · Sigma · 高 · T1553.001 T1562.001
3. [Keychain Credential Dump via security](#keychain-credential-dump-via-security) · Sigma · 高 · T1555.001
4. [Launch Agent or Daemon Plist Written by a Shell or Scripting Process](#launch-agent-or-daemon-plist-written-by-a-shell-or-scripting-process) · Sigma · 高 · T1543.001 T1543.004
5. [Local Account Hidden from the Login Window](#local-account-hidden-from-the-login-window) · Sigma · 高 · T1564.002
6. [macOS Reverse Shell via /dev/tcp](#macos-reverse-shell-via-dev-tcp) · Sigma · 高 · T1059.004
7. [Mass File Rename to Ransomware-Style Extension (macOS)](#mass-file-rename-to-ransomware-style-extension-macos) · Sigma · 高 · T1486
8. [osascript Hidden-Answer Password Prompt](#osascript-hidden-answer-password-prompt) · Sigma · 高 · T1056.002 T1059.002
9. [Account Added to the macOS Admin Group](#account-added-to-the-macos-admin-group) · Sigma · 中 · T1098
10. [DNS Query to Tunnel Service (macOS)](#dns-query-to-tunnel-service-macos) · Sigma · 中 · T1090 T1572
11. [Launch Agent or Daemon Plist Written](#launch-agent-or-daemon-plist-written) · Sigma · 中 · T1543.001 T1543.004
12. [launchctl Load from User-Writable Path](#launchctl-load-from-user-writable-path) · Sigma · 中 · T1543.001 T1543.004
13. [Local Account Created via Directory Services](#local-account-created-via-directory-services) · Sigma · 中 · T1136.001
14. [osascript Privileged Shell Command with Staging Indicators](#osascript-privileged-shell-command-with-staging-indicators) · Sigma · 中 · T1059.002
15. [Outbound Network Connection from Shell Binary (macOS)](#outbound-network-connection-from-shell-binary-macos) · Sigma · 中 · T1059.004
16. [Quarantine Attribute Removed via xattr](#quarantine-attribute-removed-via-xattr) · Sigma · 中 · T1553.001
17. [Shell Download-and-Execute Pipe Cradle](#shell-download-and-execute-pipe-cradle) · Sigma · 中 · T1059.004 T1105
18. [Shell History Destroyed in Place (macOS)](#shell-history-destroyed-in-place-macos) · Sigma · 中 · T1070.003
19. [Shell History File Deleted (macOS)](#shell-history-file-deleted-macos) · Sigma · 中 · T1070.003
20. [Shell History File Renamed Away (macOS)](#shell-history-file-renamed-away-macos) · Sigma · 中 · T1070.003
21. [SSH authorized_keys Written (macOS)](#ssh-authorized-keys-written-macos) · Sigma · 中 · T1098.004
22. [TCC Privacy Database Targeted on a Command Line](#tcc-privacy-database-targeted-on-a-command-line) · Sigma · 中 · T1005 T1548.006
23. [Unsigned or Ad-Hoc Signed Binary Executed from a Staging Directory](#unsigned-or-ad-hoc-signed-binary-executed-from-a-staging-directory) · Sigma · 中 · T1059.004 T1204.002
24. [macOS Coinminer Strings](#macos-coinminer-strings) · YARA · 低 · T1496
25. [File Renamed to Ransomware-Style Extension (macOS)](#file-renamed-to-ransomware-style-extension-macos) · Sigma · 信息 · T1486

## 1. Browser Credential Store Targeted on a Command Line

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1555.003 |

### 页面原文

Detects a database or copy utility invoked against a browser credential, cookie or wallet store (Chrome/Chromium Login Data and Cookies, Firefox logins.json and key4.db, and browser-extension wallet storage). This is the core of the AMOS / Poseidon stealer playbook; together with the TCC and keychain-dump rules it covers the three data targets of the current macOS stealer wave. Scope, precisely: this is command-line evidence, not file access. Rustinel sees the argv of the launched process, so a stealer that opens these files through its own code rather than by shelling out is not caught here.

### 说明

检测数据库工具或复制工具被拿去指向浏览器的凭据、Cookie 或钱包存储。对象包括 Chrome/Chromium 的 Login Data 和 Cookies、Firefox 的 logins.json 和 key4.db，以及浏览器扩展的钱包存储。这是 AMOS / Poseidon 窃密手册的核心。它和 TCC、钥匙串转储两条一起，覆盖当前 macOS 窃密浪潮的三个数据目标。范围要说精确：这是命令行证据，不是文件访问。Rustinel 看见的是被启动进程的 argv。窃密程序如果用自己的代码打开这些文件，而不是再拉起一个 shell，这里抓不到。

### 使用场景

- 场景：AMOS / Poseidon 一类窃密程序用命令行工具去碰浏览器凭据、Cookie 或扩展钱包。
- 命中条件：数据库或复制工具的命令行指向上述文件。
- 不覆盖：进程自己 open 这些文件、没有把路径放进 argv。

## 2. Gatekeeper Globally Disabled via spctl

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1553.001 T1562.001 |

### 页面原文

Detects `spctl --master-disable` or `--global-disable`, which turns off Gatekeeper assessment for the whole system so unsigned or freshly downloaded software runs without the usual prompts. Changing this setting is an administrative action that is rare outside deliberate lab or developer machines, which is why it is the Essential-tier Gatekeeper branch. Removing the quarantine attribute from individual files is a much more common activity and is covered separately, at a lower tier, by 0b4db6de-848b-48e5-bebc-9fc4a2e24db2.

### 说明

检测 `spctl --master-disable` 或 `--global-disable`。这会关掉整台机器的 Gatekeeper 评估，未签名或刚下载的软件不再弹出通常的提示。改这个设置是管理动作，在有意搭建的实验机或开发机之外很少见，所以它是 Essential 层的 Gatekeeper 分支。去掉单个文件的隔离属性常见得多，由级别更低的另一条规则覆盖，规则 ID 是 `0b4db6de-848b-48e5-bebc-9fc4a2e24db2`。

### 使用场景

- 场景：整机关掉 Gatekeeper，让未签名或新下载的软件直接运行。
- 命中条件：`spctl --master-disable` 或 `--global-disable`。
- 层级：原文写明这是 Essential 层。单文件去掉隔离属性不在本条。

## 3. Keychain Credential Dump via security

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1555.001 |

### 页面原文

Detects use of the macOS `security` command-line tool to dump the keychain or print stored browser/keychain passwords. Infostealers use this to harvest saved credentials, including browser "Safe Storage" keys, from the login keychain.

### 说明

检测使用 macOS 的 `security` 命令行工具转储钥匙串，或打印已保存的浏览器/钥匙串密码。窃密程序用它从登录钥匙串里收割保存的凭据，包括浏览器的 “Safe Storage” 密钥。

### 使用场景

- 场景：从登录钥匙串导出密码或浏览器 Safe Storage 密钥。
- 命中条件：`security` 被用来转储钥匙串或打印已存密码。

## 4. Launch Agent or Daemon Plist Written by a Shell or Scripting Process

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1543.001 T1543.004 |

### 页面原文

Detects a LaunchAgents or LaunchDaemons property list written by a shell or scripting interpreter (sh, bash, zsh, python, perl, ruby, osascript) or by a copy utility. Installers and management agents write launch items through their own code; a plist produced by a script is how infostealer and implant droppers install persistence, so this is the stronger branch of the generic plist-written rule (4d4f5162-7e80-4193-9da3-4e5f60712304). Provisioning scripts and developer tooling also write launch items from a shell, so it is Advanced-tier. It shows the write, not that the item was loaded.

### 说明

检测 LaunchAgents 或 LaunchDaemons 的属性列表由 shell 或脚本解释器写入，解释器包括 sh、bash、zsh、python、perl、ruby、osascript，也可以是复制工具。安装器和管理 agent 用自己的代码写启动项；由脚本产出的 plist，是窃密程序和植入体投递器安装持久化的方式，所以这是通用「plist 被写入」规则（`4d4f5162-7e80-4193-9da3-4e5f60712304`）里更强的一支。配给脚本和开发工具也会从 shell 写启动项，所以放在 Advanced 层。它显示的是写入，不是该项已经被加载。

### 使用场景

- 场景：脚本或 cp 把启动项 plist 写进 LaunchAgents / LaunchDaemons，常见于窃密和植入体投递。
- 命中条件：写入者是上述 shell、脚本解释器或复制工具。
- 层级：Advanced。安装器自己的代码写 plist 不在这支，在通用写入规则里。
- 不覆盖：不表示 launchd 已经加载了该项。

## 5. Local Account Hidden from the Login Window

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1564.002 |

### 页面原文

Detects configuration that hides a local account from the macOS login window and user lists: `dscl . -create /Users/<name> IsHidden 1`, or `defaults write` of the `Hide500Users` / `HiddenUsersList` loginwindow keys. Hiding an account is used to keep a backdoor account out of sight; a hidden account is also what some management and service accounts legitimately use, so the signal is the act of hiding, which the command line shows directly. This rule is independent of account creation and of admin-group membership (2f617384-9012-43b5-9fc5-60718293a416, 97b0f988-7268-4854-9251-4da5a8397da9).

### 说明

检测把本地账号从 macOS 登录窗口和用户列表里隐藏的配置：`dscl . -create /Users/<name> IsHidden 1`，或 `defaults write` 登录窗口的 `Hide500Users` / `HiddenUsersList`。隐藏账号被用来把后门账号留在视线之外；有些管理和服务账号也会合法地隐藏，所以信号是「做出隐藏这个动作」，命令行直接能看见。这条规则独立于创建账号，也独立于加入管理员组（`2f617384-9012-43b5-9fc5-60718293a416`、`97b0f988-7268-4854-9251-4da5a8397da9`）。

### 使用场景

- 场景：把后门账号从登录窗口藏起来。管理和服务账号也可能合法隐藏，信号是隐藏这个动作本身。
- 命中条件：`dscl` 设置 `IsHidden 1`，或 `defaults write` 那两个 loginwindow 键。
- 不覆盖：不表示账号刚被创建，也不表示它在管理员组里。

## 6. macOS Reverse Shell via /dev/tcp

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1059.004 |

### 页面原文

Detects shell command lines that wire a shell stream to the /dev/tcp pseudo-device, the classic interactive reverse shell. /dev/tcp is handled by the shell itself, and the bash Apple ships in /bin/bash (and /bin/sh, which is the same binary) supports it, as do ksh and any bash from Homebrew, MacPorts or a copy dropped by an attacker. zsh has no /dev/tcp and is not matched. A bare port check such as `echo > /dev/tcp/host/80` is not matched. Command-line evidence only: the connection itself is not observed.

### 说明

检测把 shell 流接到 `/dev/tcp` 伪设备上的命令行，也就是经典的交互式反弹 shell。`/dev/tcp` 由 shell 自己处理。Apple 随系统提供的 `/bin/bash`（以及作为同一二进制的 `/bin/sh`）支持它，ksh 以及 Homebrew、MacPorts 或攻击者丢下来的 bash 也支持。zsh 没有 `/dev/tcp`，不匹配。单纯的端口探测，例如 `echo > /dev/tcp/host/80`，不匹配。只有命令行证据，连接本身没有被观察到。

### 使用场景

- 场景：用 `/dev/tcp` 做交互式反弹 shell。
- 命中条件：bash 或 ksh 的命令行把 shell 流接到 `/dev/tcp`。原文写 Apple 自带的 `/bin/bash` 和 `/bin/sh` 支持该功能。
- 不覆盖：zsh；`echo > /dev/tcp/host/80` 这种只测端口的写法。看不见连接本身。
- 同页另一条「shell 出站连接」写 Apple 自带 bash 没有 `/dev/tcp`。两句冲突，这里照页面原文分别保留。

## 7. Mass File Rename to Ransomware-Style Extension (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1486 |

### 页面原文

Detects one process renaming at least 50 files to a ransomware-style extension within a minute, the signature of file-encrypting ransomware stamping its extension on victim files. A single rename or a handful (an encryption utility, a backup job) stays below the threshold. Correlates the matches of "File Renamed to Ransomware-Style Extension (macOS)" per process ID. Raise or lower the threshold to tune; ransomware that renames to a random or unlisted extension is not seen.

### 说明

检测一个进程在一分钟内把至少 50 个文件重命名成勒索软件风格扩展名。这是加密型勒索软件给受害者文件打扩展名的特征。一次或少量重命名（加密工具、备份作业）低于阈值。按进程 ID 关联「File Renamed to Ransomware-Style Extension (macOS)」的命中。阈值可调。改成随机或名单外扩展名的勒索软件看不见。

### 使用场景

- 场景：勒索软件批量盖扩展名。
- 命中条件：同一进程、一分钟、至少 50 次，且基规则已命中。
- 依赖：和 Informational 基规则一起加载。
- 不覆盖：次数不够，或扩展名不在名单里。

## 8. osascript Hidden-Answer Password Prompt

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | High（高） |
| 平台 | macOS |
| ATT&CK | T1056.002 T1059.002 |

### 页面原文

Detects AppleScript run through osascript that shows a `display dialog` with a hidden answer, the masked-input prompt macOS infostealers use to phish the user's login password with a native-looking window. Legitimate software almost always requests elevation through the system authorization prompt, not a hand-built password dialog. The command line shows the prompt being requested, not what the user typed or where it goes. A script that runs a privileged shell command instead of asking for a password is a different behaviour, covered separately by d3aaca03-eeea-4d6b-80a8-8e45c38b4fdd.

### 说明

检测通过 osascript 运行的 AppleScript 弹出带隐藏应答的 `display dialog`。这是掩码输入框，macOS 窃密程序用它配一个看起来像系统原生的窗口，钓用户的登录密码。合法软件几乎总是走系统授权提示来提权，而不是手做一个密码对话框。命令行显示的是「请求了这个提示」，不是用户输入了什么，也不是输入被送到哪里。脚本如果改为运行一条特权 shell 命令、而不是要密码，那是另一种行为，由 `d3aaca03-eeea-4d6b-80a8-8e45c38b4fdd` 单独覆盖。

### 使用场景

- 场景：窃密程序用 osascript 弹出伪装的密码框。
- 命中条件：命令行里是 `display dialog` 且应答被隐藏。
- 不覆盖：看不见用户输入了什么、送到哪里。特权 `do shell script` 是另一条规则。

## 9. Account Added to the macOS Admin Group

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1098 |

### 页面原文

Detects a local account being given administrator rights through directory services: `dseditgroup -o edit -a <user> ... admin`, `dscl . -append /Groups/admin GroupMembership <user>`, or `sysadminctl -addUser ... -admin` which creates an account that is an administrator from the start. Adversaries add a controlled account to the admin group to hold privileged access. Granting admin is normal during provisioning and by IT staff, so this is Advanced-tier. The command line names the target group and user; whether the change succeeded is not observed. Account creation and hidden accounts are separate rules (2f617384-9012-43b5-9fc5-60718293a416, 55eaad6e-88a1-4eae-8014-24d96a68f965).

### 说明

检测经目录服务把本地账号提成管理员：`dseditgroup -o edit -a <user> ... admin`，`dscl . -append /Groups/admin GroupMembership <user>`，或 `sysadminctl -addUser ... -admin`（创建出来就是管理员）。攻击者把受控账号加进 admin 组以保住特权访问。配给机器和 IT 人员授予管理员是正常操作，所以这是 Advanced 层。命令行给出目标组和用户；改动是否成功没有被观察到。创建账号和隐藏账号是另外的规则（`2f617384-9012-43b5-9fc5-60718293a416`、`55eaad6e-88a1-4eae-8014-24d96a68f965`）。

### 使用场景

- 场景：把账号加进 admin，或一开始就建成管理员。
- 命中条件：上述 `dseditgroup`、`dscl` 或 `sysadminctl -admin` 命令行。
- 层级：Advanced。配给和 IT 操作也会命中。
- 不覆盖：看不见修改是否成功。

## 10. DNS Query to Tunnel Service (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1090 T1572 |

### 页面原文

Detects a DNS lookup for a public tunnelling or reverse-proxy service (ngrok, Cloudflare quick tunnels, serveo, localtunnel, pinggy, bore). These services publish an internal host or a reverse shell under a throwaway public name and are a common way to expose C2, exfiltrate data or reach a foothold through a firewall. The query shows the name was resolved, not that traffic followed; developers legitimately use these services, so scope the rule to hosts where that is not expected.

### 说明

检测对公共隧道或反向代理服务的 DNS 查询，包括 ngrok、Cloudflare quick tunnel、serveo、localtunnel、pinggy、bore。这些服务用一次性公共名字公布内部主机或反弹 shell，常用来暴露 C2、外传数据，或穿过防火墙碰到据点。查询只说明名字被解析，不说明随后有流量。开发者会合法使用，应限定在不该出现这些服务的主机上。

### 使用场景

- 场景：用公共隧道域名做 C2、外传或暴露内网主机。
- 命中条件：DNS 查询打到上述名字。
- 不覆盖：不证明解析之后有连接。开发机上需要收窄。

## 11. Launch Agent or Daemon Plist Written

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1543.001 T1543.004 |

### 页面原文

Detects a property-list file written in a LaunchAgents or LaunchDaemons directory, the primary macOS persistence location. Endpoint Security reports the write when the file is closed, so this fires for a new plist and for an existing one that is rewritten; it does not show that the item was ever loaded (see the launchctl rule, 578195d3-de1a-4c46-84c8-b246a060474c, for activation). Application installers and management tools drop launch items here constantly, so this is Advanced-tier. Writes by Apple's system components, the installer, Homebrew and common management agents are excluded by writer; when the writer is unknown the event is kept. The same location written by a shell or scripting interpreter is a stronger signal covered separately by 8da551dd-08cf-4b73-b3cc-a18708f548b4.

### 说明

检测在 LaunchAgents 或 LaunchDaemons 目录写入属性列表文件。这是 macOS 最主要的持久化位置。Endpoint Security 在文件关闭时报告写入，所以新 plist 和重写已有 plist 都会响；它不表示该项曾经被加载（加载看 launchctl 规则 `578195d3-de1a-4c46-84c8-b246a060474c`）。应用安装器和管理工具经常往这里丢启动项，所以是 Advanced 层。Apple 系统组件、安装器、Homebrew 和常见管理 agent 的写入按写入者排除；写入者未知时事件保留。同一位置若由 shell 或脚本解释器写入，是更强的信号，由 `8da551dd-08cf-4b73-b3cc-a18708f548b4` 单独覆盖。

### 使用场景

- 场景：任意进程向启动项目录写入 plist。安装器也会这样，所以是 Advanced。
- 命中条件：文件关闭时的写入，包括新建和重写。
- 排除：Apple 系统组件、安装器、Homebrew 和常见管理 agent。未知写入者保留。
- 不覆盖：不表示已经被 launchctl 加载。脚本写入走更强的那一条。

## 12. launchctl Load from User-Writable Path

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1543.001 T1543.004 |

### 页面原文

Detects `launchctl load` or `launchctl bootstrap` of a property list located in a temporary or shared directory (/tmp, /var/tmp, /Users/Shared, /var/folders; /private/ forms included). This is the activation-side complement to the launch-item write rules: it catches a plist being loaded from a staging location even when the earlier write was not seen. `load` and `bootstrap` are matched as subcommands, not as substrings, so `unload`, `launchctl list` and paths containing the word do not match. The command line shows the request, not whether launchd accepted the job.

### 说明

检测 `launchctl load` 或 `launchctl bootstrap` 加载位于临时或共享目录的属性列表。目录包括 `/tmp`、`/var/tmp`、`/Users/Shared`、`/var/folders`，以及 `/private/` 形式。这是启动项写入规则在「激活」一侧的互补：即使更早的写入没看见，也能抓住从暂存位置加载 plist。`load` 和 `bootstrap` 按子命令匹配，不是按子串，所以 `unload`、`launchctl list` 以及路径里碰巧含这些词的情况不匹配。命令行表示的是请求，不是 launchd 接受了这个作业。

### 使用场景

- 场景：从暂存目录激活一个启动项，即使前面的写入没被看到。
- 命中条件：`launchctl` 的子命令是 `load` 或 `bootstrap`，且 plist 在上述目录。
- 不覆盖：`unload`、`launchctl list`。不表示 launchd 接受了作业。

## 13. Local Account Created via Directory Services

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1136.001 |

### 页面原文

Detects creation of a local user account with `dscl . -create /Users/...` or `sysadminctl -addUser`. Adversaries create accounts to keep a way back onto the machine. Account creation alone is also what provisioning, MDM and IT tooling do all day, so this is Advanced-tier and says nothing about privilege: adding an account to the admin group (97b0f988-7268-4854-9251-4da5a8397da9) and hiding an account from the login window (55eaad6e-88a1-4eae-8014-24d96a68f965) are separate rules.

### 说明

检测用 `dscl . -create /Users/...` 或 `sysadminctl -addUser` 创建本地用户。攻击者创建账号是为了留一条回到这台机器的路。只创建账号也是配给、MDM 和 IT 工具整天在做的事，所以这是 Advanced 层，并且完全不说明特权：把账号加进 admin 组（`97b0f988-7268-4854-9251-4da5a8397da9`）和从登录窗口隐藏账号（`55eaad6e-88a1-4eae-8014-24d96a68f965`）是另外的规则。

### 使用场景

- 场景：创建本地账号，作为回来的入口。配给和 MDM 同样会创建。
- 命中条件：`dscl -create /Users/...` 或 `sysadminctl -addUser`。
- 层级：Advanced。不说明这个账号有没有特权。

## 14. osascript Privileged Shell Command with Staging Indicators

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1059.002 |

### 页面原文

Detects AppleScript run through osascript that executes `do shell script ... with administrator privileges` and whose command carries payload-staging indicators: a download tool, chmod, xattr, base64, credential tooling or a temporary path. Infostealer droppers use this to run the next stage as root after the victim approves a system authorization prompt. Legitimate installers and helper apps also request elevation this way and run shell setup commands, so this is Advanced-tier. Interpreter names alone (bash, python) are deliberately not treated as staging indicators. The hidden-answer password dialog is a separate behaviour covered by 6b2d3f40-5c6e-4f71-9b81-2c3d4e5f6012.

### 说明

检测通过 osascript 运行的 AppleScript 执行 `do shell script ... with administrator privileges`，并且命令带有载荷落地指标：下载工具、chmod、xattr、base64、凭据工具或临时路径。窃密投递器在受害者批准系统授权提示之后，用它以 root 跑下一阶段。合法安装器和辅助应用也会这样请求提权并跑 shell 安装命令，所以是 Advanced 层。单独的解释器名字（bash、python）故意不算落地指标。隐藏应答的密码对话框是另一种行为，由 `6b2d3f40-5c6e-4f71-9b81-2c3d4e5f6012` 覆盖。

### 使用场景

- 场景：窃密投递器借系统授权提示，以 root 跑带落地特征的 shell 命令。
- 命中条件：`do shell script ... with administrator privileges`，并且命令里有下载、chmod、xattr、base64、凭据工具或临时路径。
- 层级：Advanced。合法安装器也会提权跑安装命令。
- 不覆盖：只有 bash、python 这种解释器名字，没有落地指标。

## 15. Outbound Network Connection from Shell Binary (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1059.004 |

### 页面原文

Detects a network connection attributed to a shell binary (bash, sh, dash, zsh, ksh) with a public destination. A shell only opens sockets itself through a `/dev/tcp` redirect or a built-in such as zsh's ztcp, which is the shape of a reverse shell; ordinary downloads go through curl or similar and are attributed to those. This is the macOS port of the Linux rule and the safety net for a reverse shell whose command line was not captured. macOS does not report direction (Initiated), so accepted connections are not excluded; a shell accepting connections is itself unusual. Process attribution of network events is reliable from Rustinel 1.7.0. Apple's stock /bin/bash is built without /dev/tcp, so the common trigger is a Homebrew or copied bash. Add legitimate public endpoints to the non-public filter as tuning.

### 说明

检测归因到 shell 二进制的、目的地为公网的网络连接。shell 包括 bash、sh、dash、zsh、ksh。shell 自己打开套接字，只会发生在 `/dev/tcp` 重定向，或 zsh 的 ztcp 这类内建功能上，这正是反弹 shell 的形态；普通下载走 curl 一类工具，会归因到那些工具。这是 Linux 那条规则的 macOS 移植，也是命令行没捕到的反弹 shell 的安全网。macOS 不报告方向（没有 `Initiated`），所以接受进来的连接排不掉；shell 接受连接本身就不寻常。网络事件的进程归因从 Rustinel 1.7.0 起可靠。Apple 自带的 `/bin/bash` 编译时没有 `/dev/tcp`，所以常见触发是 Homebrew 或拷贝来的 bash。合法公网端点应加进非公网过滤里调优。

### 使用场景

- 场景：shell 自己连向公网，用来兜住命令行没采到的反弹 shell。
- 命中条件：连接归因到上述 shell，目的地是公网。归因从 1.7.0 起可靠。
- 原文写：Apple 自带 `/bin/bash` 没有 `/dev/tcp`，常见是 Homebrew 或拷贝来的 bash。这和同页「macOS Reverse Shell via /dev/tcp」关于自带 bash 的说法冲突。
- 不覆盖：没有 `Initiated`，接受的连接排不掉。普通 curl 下载不会算到 shell 头上。

## 16. Quarantine Attribute Removed via xattr

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1553.001 |

### 页面原文

Detects `xattr` removing the com.apple.quarantine attribute, either by name (`xattr -d com.apple.quarantine`) or by clearing every extended attribute (`xattr -c` / `-cr`). The quarantine attribute is what makes Gatekeeper prompt for downloaded software, so removing it is a common step in fake-installer and infostealer chains, and `xattr -c` is the form such installers tell the victim to paste into Terminal. The same command is routine for developers, package managers and device management, so this rule is Advanced-tier and excludes launchers that are known to do it. It sees the command line only: whether the attribute was present, and what the file was, are not observed. The system-wide `spctl --master-disable` change is a separate, rarer action covered by 5c3e4051-6d7f-4082-8c92-3d4e5f601203.

### 说明

检测 `xattr` 去掉 `com.apple.quarantine` 属性。可以按名字删（`xattr -d com.apple.quarantine`），也可以清掉全部扩展属性（`xattr -c` / `-cr`）。隔离属性是 Gatekeeper 对下载软件弹出提示的原因，去掉它是假安装包和窃密链里的常见步骤，`xattr -c` 就是这类安装包让受害者贴进终端的那种形式。同一条命令对开发者、包管理器和设备管理也很常规，所以是 Advanced 层，并排除已知会这么做的启动器。只看见命令行：属性当时在不在、文件是什么，都观察不到。全系统的 `spctl --master-disable` 是更少见的另一个动作，由 `5c3e4051-6d7f-4082-8c92-3d4e5f601203` 覆盖。

### 使用场景

- 场景：假安装包或窃密链让用户去掉下载隔离，从而跳过 Gatekeeper 提示。
- 命中条件：`xattr -d com.apple.quarantine`，或 `xattr -c` / `-cr`。
- 层级：Advanced。开发者和包管理器也会这么做；已知启动器被排除。
- 不覆盖：看不见属性是否真的存在，也看不见目标文件。整机关 Gatekeeper 是另一条。

## 17. Shell Download-and-Execute Pipe Cradle

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1059.004 T1105 |

### 页面原文

Detects a shell invoked with an inline command that downloads remote content with curl or wget and pipes it directly into an interpreter for execution - a common macOS payload-staging and fake-installer technique. Noisier where developer install one-liners are common, so placed in the Advanced tier. The pipe target must be a shell as a whole word, so verification pipes such as `curl ... | shasum -a 256` do not match. Command-line evidence only: the download and execution are not observed.

### 说明

检测 shell 被带内联命令拉起，用 curl 或 wget 下载远程内容并直接管道进解释器执行。这是常见的 macOS 载荷落地和假安装包手法。开发者安装一行命令常见的地方会更吵，所以放在 Advanced 层。管道的目标必须是作为整词出现的 shell，因此 `curl ... | shasum -a 256` 这种校验管道不匹配。只有命令行证据，下载和执行本身没有被观察到。

### 使用场景

- 场景：假安装包或投递阶段的「下载并管道执行」。
- 命中条件：内联命令里 curl/wget 管道进入作为整词的 shell。
- 层级：Advanced。
- 不覆盖：管道进 `shasum` 一类校验命令。看不见下载和执行是否真的发生。

## 18. Shell History Destroyed in Place (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1070.003 |

### 页面原文

Detects a history file being emptied or overwritten in place rather than deleted - `truncate -s 0 ~/.zsh_history`, `cat /dev/null > ~/.zsh_history`, or symlinking the history file at /dev/null so nothing is ever written again. None of these produce a delete or a rename, and the resulting write is indistinguishable from zsh saving its own history, so the command line is the only place this behaviour is visible. Companion to the delete (ffd3b3b3-9fd4-4fd2-9988-fe837e062181) and rename (457c6ee7-e5d8-4f06-b25e-a7a3d40e354d) rules. Note: macOS ships no `shred`; `rm -P` is the local equivalent and leaves a delete event, which the companion delete rule catches. Known gap: the history file has to appear literally on the command line, so indirection through a variable (`truncate -s 0 "$HISTFILE"`) is not matched.

### 说明

检测历史文件被原地清空或覆盖，而不是删除。例子是 `truncate -s 0 ~/.zsh_history`、`cat /dev/null > ~/.zsh_history`，或把历史文件符号链接到 `/dev/null`。这些不产生删除或重命名，写出来的内容同 zsh 保存自己的历史无法区分，所以只有命令行能看见。配套删除规则 `ffd3b3b3-9fd4-4fd2-9988-fe837e062181` 和重命名规则 `457c6ee7-e5d8-4f06-b25e-a7a3d40e354d`。macOS 不带 `shred`；本地对应物是 `rm -P`，它会留下删除事件，由配套的删除规则接住。已知缺口：历史文件必须字面出现在命令行上，`truncate -s 0 "$HISTFILE"` 不匹配。

### 使用场景

- 场景：清空 zsh 历史但不删除文件。
- 命中条件：命令行字面包含历史文件，并且是 truncate、重定向清空或链到 `/dev/null`。
- 不覆盖：变量间接引用。`rm -P` 走删除规则，不走本条。

## 19. Shell History File Deleted (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1070.003 |

### 页面原文

Detects deletion of a shell history file on macOS (.zsh_history is the primary target on modern macOS, .bash_history on older setups) - an almost-universal attacker hygiene step and a cheap post-compromise tripwire. This rule is deliberately scoped to `file_delete`. Endpoint Security emits a Modify on the close of any written file, so every zsh session that saves its history on exit produces a `file_event` on .zsh_history; a `file_event` rule on these filenames therefore fires on normal use and never sees a deletion, since a delete is not a member of `file_event`. Companion rules cover renaming a history file out of place (457c6ee7-e5d8-4f06-b25e-a7a3d40e354d) and destroying its contents in place (40b5bf5b-055e-4db2-90df-bd2968ddad9f).

### 说明

检测删除 macOS 上的 shell 历史文件。现代 macOS 的主要目标是 `.zsh_history`，较老环境是 `.bash_history`。这几乎是攻击者都会做的卫生步骤，也是便宜的失陷后绊线。规则故意限定在 `file_delete`。Endpoint Security 会在任何被写过的文件关闭时发出 Modify，所以每个退出时保存历史的 zsh 会话都会在 `.zsh_history` 上产生 `file_event`。因此这些文件名上的 `file_event` 规则会在正常使用时响，而且永远看不见删除，因为删除不是 `file_event` 的成员。配套规则覆盖把历史文件移走（`457c6ee7-e5d8-4f06-b25e-a7a3d40e354d`）和原地摧毁内容（`40b5bf5b-055e-4db2-90df-bd2968ddad9f`）。

### 使用场景

- 场景：删除 `.zsh_history` 或 `.bash_history`，作为失陷后绊线。
- 命中条件：`file_delete`。
- 不要改挂到 `file_event`：zsh 正常退出就是一次 Modify，会误报，并且仍然看不见删除。

## 20. Shell History File Renamed Away (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1070.003 |

### 页面原文

Detects a shell history file being renamed out of place on macOS - `mv ~/.zsh_history /tmp/x`, or moving it aside before dropping a sanitized replacement. Matching is on `SourceFilename`, the pre-rename name, so this fires only when a history file is the thing being moved. The direction matters: zsh with HIST_SAVE_BY_COPY (the default) saves history by writing a temporary file and renaming it *onto* .zsh_history on every shell exit. That rename has a temporary as its source and does not match here.

### 说明

检测 macOS 上 shell 历史文件被移走，例如 `mv ~/.zsh_history /tmp/x`，或先挪开再放一份洗过的替代。匹配的是 `SourceFilename`，即重命名前的名字，所以只有被移动的是历史文件才会响。方向重要：zsh 默认 `HIST_SAVE_BY_COPY`，每次退出都是写临时文件再重命名到 `.zsh_history` 上。那次重命名的源是临时文件，这里不匹配。

### 使用场景

- 场景：把 zsh/bash 历史文件挪走。
- 命中条件：重命名源是历史文件。
- 不覆盖：zsh 正常保存历史时「临时文件改名覆盖 `.zsh_history`」。

## 21. SSH authorized_keys Written (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1098.004 |

### 页面原文

Detects a write to a user's SSH authorized_keys file on macOS, the file that lets a holder of the matching private key log in over SSH. Endpoint Security reports a Modify when a written file is closed, so this fires for a new file, an appended key and a rewrite alike; it cannot tell a malicious key from an administrator's. `ssh-copy-id`, MDM and configuration management all write this file, so it is Advanced-tier. Writes by known management agents are excluded by writer; an unknown writer is kept. macOS port of the Linux authorized_keys rule.

### 说明

检测写入用户的 SSH `authorized_keys`。持有对应私钥的人可以经 SSH 登录。Endpoint Security 在被写过的文件关闭时报告 Modify，所以新文件、追加的密钥和重写都会响；它分不出恶意密钥和管理员的密钥。`ssh-copy-id`、MDM 和配置管理都会写这个文件，所以是 Advanced 层。已知管理 agent 的写入按写入者排除；未知写入者保留。这是 Linux `authorized_keys` 规则的 macOS 移植。

### 使用场景

- 场景：写入 SSH 公钥。管理员和 MDM 也会写，所以是 Advanced。
- 命中条件：文件关闭时的 Modify，包括新建、追加和重写。
- 排除：已知管理 agent。未知写入者保留。
- 不覆盖：分不出这把钥匙是攻击者的还是管理员的。

## 22. TCC Privacy Database Targeted on a Command Line

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1005 T1548.006 |

### 页面原文

Detects a database, copy or dump utility invoked against the TCC privacy database (TCC.db). Reading or patching TCC is the permission-bypass step of essentially every documented macOS stealer and implant (AMOS and XCSSET lineage), because it lets malware grant itself access to protected resources. Scope, precisely: this is command-line evidence, not file access. Rustinel sees the argv of the process that was launched - it does not observe the read, so a program that opens TCC.db through its own code is invisible here, and a command that names the path without reading it still matches. The earlier version of this rule matched any command line containing 'TCC.db' with no tool gating at all, which alerted on `grep TCC.db`, on an administrator listing the file, and on security tooling auditing TCC state - it was shipping at level `high` in the Essential pack. It is tier Advanced now, and the title says what is observed.

### 说明

检测数据库、复制或转储工具被拿去指向 TCC 隐私数据库（`TCC.db`）。读取或改 TCC 是几乎每一份已记录的 macOS 窃密程序和植入体（AMOS 和 XCSSET 一系）绕过权限的那一步，因为这样恶意软件可以给自己授予受保护资源的访问。范围要精确：这是命令行证据，不是文件访问。Rustinel 看见的是被启动进程的 argv，它观察不到那次读取，所以用自己的代码打开 `TCC.db` 的程序在这里是看不见的；反过来，命令点了这个路径但并没有读，仍然会匹配。这条规则的早期版本匹配任何含 `TCC.db` 的命令行，完全没有工具限制，于是 `grep TCC.db`、管理员列这个文件、安全工具审计 TCC 状态都会告警，并且当时以 `high` 放在 Essential 包里。现在层级是 Advanced，标题改成描述实际观察到的东西。

### 使用场景

- 场景：窃密或植入体用命令行工具去读或改 TCC.db，以便自己授权。
- 命中条件：数据库、复制或转储工具的 argv 指向 `TCC.db`。
- 不覆盖：程序自己打开 `TCC.db`。点了路径但没读，仍然会匹配。
- 层级：已从 Essential / high 降到 Advanced。早期「任意命令行含 TCC.db」会打到 grep 和管理员。

## 23. Unsigned or Ad-Hoc Signed Binary Executed from a Staging Directory

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Medium（中） |
| 平台 | macOS |
| ATT&CK | T1059.004 T1204.002 |

### 页面原文

Detects a process started from a staging location (/tmp, /var/tmp, /Users/Shared, or a Downloads folder) whose code signature is neither Apple's nor a developer team's: it is not an Apple platform binary and carries no Team ID. That is the shape of a dropped stealer or fake-installer payload, which is ad-hoc signed or unsigned. Endpoint Security supplies the signing context at exec time. Compilers on Apple silicon ad-hoc sign everything they link, so build output run from a temporary directory also matches; this is Advanced-tier and expects tuning on developer machines. A binary signed by an identified developer or Apple is excluded, which also means a payload signed with a stolen or purchased developer certificate is not caught here. macOS resolves /tmp and /var/tmp to /private/..., so both forms are matched. The earlier version of this rule matched any process image under these paths regardless of signing and also claimed masquerading (T1036), which the telemetry does not show.

### 说明

检测从暂存位置启动的进程，位置包括 `/tmp`、`/var/tmp`、`/Users/Shared` 或 Downloads 文件夹，并且代码签名既不是 Apple 的，也不是某个开发者团队的：它不是 Apple 平台二进制，也没有 Team ID。这就是丢下来的窃密程序或假安装包载荷的形态，它们是 ad-hoc 签名或未签名。Endpoint Security 在 exec 时提供签名上下文。Apple 芯片上的编译器会给它们链接出来的一切做 ad-hoc 签名，所以从临时目录跑构建产物也会匹配；这是 Advanced 层，开发机上预期要调优。由已识别的开发者或 Apple 签名的二进制被排除，这也意味着用偷来或买来的开发者证书签名的载荷不会被这条抓住。macOS 把 `/tmp` 和 `/var/tmp` 解析成 `/private/...`，两种形式都匹配。早期版本不管签名，匹配这些路径下的任何进程映像，还声称了伪装（T1036），而遥测并不显示伪装。

### 使用场景

- 场景：从暂存目录或 Downloads 执行未签名或 ad-hoc 签名的窃密/假安装包。
- 命中条件：exec 时不是 Apple 平台二进制，且没有 Team ID，路径在上述目录（含 `/private` 形式）。
- 层级：Advanced。Apple 芯片上编译器的 ad-hoc 签名会让临时目录里的构建产物也命中。
- 不覆盖：有 Team ID 或 Apple 签名的载荷，包括偷来或买来的开发者证书。不表示进程在伪装。

## 24. macOS Coinminer Strings

| 项 | 内容 |
|----|------|
| 引擎 | YARA |
| 级别 | Low（低） |
| 平台 | macOS |
| ATT&CK | T1496 |

### 页面原文

Detects the presence of an XMRig-style cryptominer (Mach-O binaries) from at least two independent marker classes (identity, pool protocol, algorithm, public pool). A match shows miner software is on disk; it does not prove unauthorized or malicious use, so triage against approved mining before escalating.

### 说明

从至少两类互相独立的标记检测 XMRig 风格挖矿程序（Mach-O）。标记类包括身份、矿池协议、算法、公共矿池。命中说明磁盘上有矿工程序，不说明未经授权或恶意使用。升级之前先对照已批准的挖矿做分诊。

### 使用场景

- 场景：磁盘上出现 XMRig 一类 Mach-O 矿工。
- 命中条件：YARA 至少命中两类标记。
- 不覆盖：不证明正在挖或未授权。

## 25. File Renamed to Ransomware-Style Extension (macOS)

| 项 | 内容 |
|----|------|
| 引擎 | Sigma |
| 级别 | Informational（信息） |
| 平台 | macOS |
| ATT&CK | T1486 |

### 页面原文

Base rule for the mass-rename correlation: a file renamed so that it ends in an extension typical of ransomware (.locked, .encrypted, .crypted, .crypt, .enc, .ransom, .lockbit, .wncry or a variant embedding one of those words). One match is ordinary (a user can name a file anything), so this rule is informational on its own; the correlation "Mass File Rename to Ransomware-Style Extension (macOS)" is the detection. Both load together.

### 说明

批量重命名关联的基规则：文件被重命名，新名字以勒索软件典型扩展名结尾，包括 `.locked`、`.encrypted`、`.crypted`、`.crypt`、`.enc`、`.ransom`、`.lockbit`、`.wncry`，或嵌入这些词的变体。一次命中是普通的，所以这条自己只是 informational。检测是关联规则「Mass File Rename to Ransomware-Style Extension (macOS)」。两条一起加载。

### 使用场景

- 场景：给批量改扩展名的关联规则提供单次事件。不要单独当告警。
- 命中条件：一次重命名落到上述扩展名。
- 依赖：和 High 关联规则一起加载。
