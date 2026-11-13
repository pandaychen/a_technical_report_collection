# Rustinel 规则库全文

来源：[https://rustinel.io/rules/](https://rustinel.io/rules/)。保存日期 2026-11-13。页脚版本 v1.9.1。

目录页共 120 条。下面三份是按平台拆开的全文，每条包含页面原文、中文说明、使用场景。目录页没有单独的使用场景栏，使用场景只整理原文里已经写明的攻击情形、命中条件、前置条件和缺口。

| 平台 | 条数 | 文件 |
|------|------|------|
| Linux | 31 | [linux.md](linux.md) |
| macOS | 25 | [macos.md](macos.md) |
| Windows | 64 | [windows.md](windows.md) |

目录页不包含每条规则详情页里的 Sigma/YARA YAML。这里也没有补写规则源码。

页面转成 Markdown 时，四处分隔符被当成标签吃掉了，已按原始页面文本补回：`/proc/<pid>/cmdline`、`/Users/<name>`、`dseditgroup` 和 `GroupMembership` 里的 `<user>`。
