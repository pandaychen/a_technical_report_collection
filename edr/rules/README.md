# Rustinel 规则库全文

来源：[https://rustinel.io/rules/](https://rustinel.io/rules/)。保存日期 2026-11-13。页脚版本 v1.9.1。

目录页共 120 条。下面三份是按平台拆开的全文，每条包含页面原文、中文说明、使用场景，以及官方规则仓库里对应文件的全文。目录页没有单独的使用场景栏，使用场景只整理原文里已经写明的攻击情形、命中条件、前置条件和缺口。

| 平台 | 条数 | 文件 |
|------|------|------|
| Linux | 31 | [linux.md](linux.md) |
| macOS | 25 | [macos.md](macos.md) |
| Windows | 64 | [windows.md](windows.md) |

## 检测语法从哪来

目录页本身没有 Sigma/YARA。每条「检测语法」是规则仓库文件原文，不是根据目录说明改写的。

- 仓库：[Karib0u/rustinel-rules](https://github.com/Karib0u/rustinel-rules)
- 提交：`7ab0082`（2026-11-10，浅克隆当时的 `main`）
- Sigma：`rules/sigma/<os>/*.yml`，按 `title:` 与目录标题精确对齐
- YARA：`rules/yara/<os>/*.yar`。同名的 Msfvenom、Sliver、XMRig 按平台目录分开，不按标题单独对齐

网站目录是 v1.9.1 的页面快照，规则仓库是另一份制品。两边标题对得上，但仓库正文可能比页面说明更新。以文件里的 `detection` / `condition` 为准。

这次克隆里还有 14 条 Sigma 不在这 120 条目录里，没有写进三份文档：

- Linux：PAM Configuration or Module Tampering；Linux Audit Rules Deleted or Auditing Disabled；Cloud Instance Metadata Credential Request from the Command Line；Cryptominer Command Line；Scripted Reverse Shell via Python, Perl, PHP or Ruby
- macOS：Authorization Plugin Written to SecurityAgentPlugins；Shell Profile Modified by a Shell or Scripting Process；Password Validation via dscl -authonly；Login Hook or Login Item Added from the Command Line；Root Certificate Added to the Trust Store via security
- Windows：Microsoft Defender Exclusion or Disable via PowerShell Command Line；Windows Firewall Disabled from the Command Line；Rclone Used to Copy Data to a Remote Storage；Web Server or SQL Server Spawning a Command Shell

页面转成 Markdown 时，四处分隔符被当成标签吃掉了，已按原始页面文本补回：`/proc/<pid>/cmdline`、`/Users/<name>`、`dseditgroup` 和 `GroupMembership` 里的 `<user>`。
