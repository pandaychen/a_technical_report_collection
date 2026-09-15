# Plan：Nginx + cloudflared Quick Tunnel 外网暴露

> 时间：2026-08-03 20:18 (UTC+8)  
> 机器：外网 IP `1.1.1.1`  
> 状态：文档交付（未在目标机实操）

## 目标

在目标机本机部署 Nginx（`127.0.0.1:8080`），使用用户指定命令：

```bash
nohup cloudflared tunnel --url http://127.0.0.1:8080 --no-autoupdate
```

通过 Cloudflare Quick Tunnel 对外暴露 HTTP 服务，并产出可执行部署文档。

## 选型结论

| 组件 | 选择 | 理由 |
|---|---|---|
| Web 服务 | Nginx | 用户指定可选；轻量、稳定、易加鉴权 |
| 隧道 | cloudflared Quick Tunnel（`--url`） | 与用户命令一致；免账号、免入站端口 |
| 进程托管 | nohup（主）+ systemd（推荐增强） | 满足用户 nohup 要求，同时给出更稳方案 |

## 未拍板项（如需继续）

1. 是否需要**固定域名**？若需要，应升级 Named Tunnel。
2. 目标机 OS / 架构？（文档已覆盖 amd64/arm64 通用安装）
3. 是否需要 Nginx `auth_basic` 或 Cloudflare Access？

## 产出

- `docs/deploy/2026-08-03-nginx-cloudflared-tunnel部署文档.md`
- `transcript/2026-08-03-nginx-cloudflared-tunnel-qa.md`
