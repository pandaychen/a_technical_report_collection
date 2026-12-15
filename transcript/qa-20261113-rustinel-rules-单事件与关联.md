# Rustinel 规则是不是都是单事件

> 日期：2026-11-13
> 参与方：用户 + Cursor Agent

## 用户要求

该项目支持的规则是不是都是单事件规则，有没有多个事件关联的规则。

## 结论

不是。引擎先对单条归一化事件做无状态 Sigma 匹配，再对已经命中的规则做窗口关联。关联告警额外发出，不占「同一事件只报最高严重级别」的那个名额。规则热加载会清空关联窗口。

策展库 120 条里有 4 条 Sigma `correlation` 规则，其余是单事件 Sigma 或 YARA。YARA 是文件内容匹配，不是事件关联。

| 规则 | 平台 | 类型 | 窗口 |
|------|------|------|------|
| Mass File Rename to Ransomware-Style Extension (Linux) | Linux | event_count，同一 ProcessId，基规则命中 ≥ 50 | 1 分钟 |
| Mass File Rename (macOS) | macOS | 同上 | 1 分钟 |
| Mass File Rename to Ransomware-Style Extension | Windows | 同上 | 1 分钟 |
| Account Created and Added to Privileged Group | Windows | temporal，同一 SubjectLogonId，4720 与加入特权组两条基规则都命中 | 10 分钟 |

三条批量重命名的基规则、以及 Windows 的 User Account Created、Member Added to Privileged Group，本身仍是单事件规则。同一条规则里多个 `selection` 用 `and` 连起来，约束的仍是这一条事件，不是跨事件关联。

2026-08-19 的 SigmaHQ 测量写明：公开语料里没有规则使用 Sigma 关联，关联只会被自定义规则包用到。上面 4 条属于 Rustinel 自己的策展库，不在那次 SigmaHQ 统计里。

依据：`edr/rules/{linux,macos,windows}.md` 中带 `correlation:` 的规则全文（仓库 `7ab0082`），以及 `edr/rustinel-sigma-vs-yara-翻译与总结-20261113.md`、`edr/rustinel-sigma-coverage-measured-翻译与总结-20261113.md`。
