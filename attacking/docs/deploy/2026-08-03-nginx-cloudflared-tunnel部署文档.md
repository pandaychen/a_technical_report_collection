# Nginx + Cloudflare Tunnel（Quick Tunnel）外网暴露部署文档

> 日期：2026-08-03  
> 目标机器外网 IP：`1.1.1.1`（本机回环服务无需对该 IP 开端口）  
> 方案：本机 Nginx 监听 `127.0.0.1:8080` + `cloudflared` Quick Tunnel 出站隧道  
> 适用场景：临时演示 / 内网穿透联调 / 不开放公网入站端口

---

## 1. 方案说明

### 1.1 架构

```mermaid
flowchart LR
  Client["外网客户端"] --> CF["Cloudflare Edge"]
  CF --> Tunnel["cloudflared<br/>出站隧道"]
  Tunnel --> Nginx["Nginx<br/>127.0.0.1:8080"]
  Nginx --> Static["静态页 / 反向代理业务"]
```

### 1.2 为什么选这套

| 项 | 说明 |
|---|---|
| 无需开放入站端口 | `cloudflared` 主动连 Cloudflare，防火墙只需允许出站 HTTPS |
| 快速可用 | `--url` 为 Quick Tunnel，无需预先创建 Named Tunnel |
| 与 Nginx 解耦 | Nginx 只绑本机回环，攻击面可控 |
| 证书由 Cloudflare 处理 | 公网侧自动 HTTPS |

### 1.3 重要限制（务必读）

1. **Quick Tunnel（`--url`）生成的是临时域名**（形如 `https://xxxx.trycloudflare.com`），进程重启后 URL 通常会变。
2. **不适合生产长期固定域名**；生产请改用 Named Tunnel + Cloudflare 账号 + 自定义域名。
3. Quick Tunnel **无访问鉴权**，URL 泄露即等于服务公开。
4. 本文仅覆盖**合法自有机器上的服务暴露**，请勿用于未授权访问、隐蔽通道或攻击用途。

---

## 2. 环境要求

| 项目 | 建议 |
|---|---|
| OS | Linux x86_64 / aarch64（Ubuntu 20.04+/CentOS 7+/Debian 11+） |
| 权限 | 安装软件需 `sudo`；运行 tunnel 可用普通用户 |
| 网络 | 能访问 `cloudflare.com` / `trycloudflare.com`（出站 443） |
| 端口 | 本机 `8080` 未被占用 |

检查命令：

```bash
uname -m
id
ss -lntp | grep 8080 || true
curl -I https://1.1.1.1
```

---

## 3. 安装 Nginx（监听 127.0.0.1:8080）

### 3.1 安装

**Debian / Ubuntu：**

```bash
sudo apt update
sudo apt install -y nginx
```

**RHEL / CentOS / Rocky：**

```bash
sudo yum install -y epel-release
sudo yum install -y nginx
# 或 dnf install -y nginx
```

### 3.2 配置站点（仅本机回环）

创建配置（路径按发行版二选一）：

```bash
# Ubuntu/Debian
sudo tee /etc/nginx/sites-available/local-8080.conf >/dev/null <<'EOF'
server {
    listen 127.0.0.1:8080;
    server_name _;

    root /var/www/html;
    index index.html;

    access_log /var/log/nginx/local-8080.access.log;
    error_log  /var/log/nginx/local-8080.error.log;

    location / {
        try_files $uri $uri/ =404;
    }

    # 健康检查
    location = /healthz {
        default_type text/plain;
        return 200 "ok\n";
    }
}
EOF

sudo ln -sf /etc/nginx/sites-available/local-8080.conf /etc/nginx/sites-enabled/local-8080.conf
# 若默认站点占用冲突，可禁用：
# sudo rm -f /etc/nginx/sites-enabled/default
```

**RHEL 系**（无 sites-available 时）：

```bash
sudo tee /etc/nginx/conf.d/local-8080.conf >/dev/null <<'EOF'
server {
    listen 127.0.0.1:8080;
    server_name _;

    root /usr/share/nginx/html;
    index index.html;

    access_log /var/log/nginx/local-8080.access.log;
    error_log  /var/log/nginx/local-8080.error.log;

    location / {
        try_files $uri $uri/ =404;
    }

    location = /healthz {
        default_type text/plain;
        return 200 "ok\n";
    }
}
EOF
```

放一个简单首页（按 root 路径调整）：

```bash
echo '<h1>nginx via cloudflared</h1><p>host: '"$(hostname)"'</p>' | sudo tee /var/www/html/index.html
# RHEL 系可能是：
# echo '<h1>nginx via cloudflared</h1>' | sudo tee /usr/share/nginx/html/index.html
```

### 3.3 校验并启动

```bash
sudo nginx -t
sudo systemctl enable --now nginx
# 若已在跑：
sudo systemctl reload nginx

curl -sS http://127.0.0.1:8080/healthz
curl -sS http://127.0.0.1:8080/ | head
```

预期：`healthz` 返回 `ok`，首页有 HTML。

> 安全建议：`listen 127.0.0.1:8080`，**不要**写成 `0.0.0.0:8080`，避免绕过隧道直连公网 IP:8080。

---

## 4. 安装 cloudflared

### 4.1 官方二进制（推荐，跨发行版通用）

```bash
# 确认架构
ARCH=$(uname -m)
case "$ARCH" in
  x86_64)  CF_ARCH=amd64 ;;
  aarch64) CF_ARCH=arm64 ;;
  *) echo "unsupported arch: $ARCH"; exit 1 ;;
esac

cd /tmp
curl -fsSL -o cloudflared.deb \
  "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${CF_ARCH}.deb" \
  || true

# Debian/Ubuntu 用 deb；其他系统用二进制
if command -v dpkg >/dev/null 2>&1 && [ -f cloudflared.deb ] && file cloudflared.deb | grep -qi debian; then
  sudo dpkg -i cloudflared.deb || {
    curl -fsSL -o cloudflared \
      "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${CF_ARCH}"
    chmod +x cloudflared
    sudo mv cloudflared /usr/local/bin/cloudflared
  }
else
  curl -fsSL -o cloudflared \
    "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-${CF_ARCH}"
  chmod +x cloudflared
  sudo mv cloudflared /usr/local/bin/cloudflared
fi

cloudflared --version
```

### 4.2 用包管理器（可选）

**Ubuntu（Cloudflare 官方 apt，示例）：**

```bash
# 以 Cloudflare 当前文档为准；若 apt 源变更请查官方安装页
# https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/
```

---

## 5. 用 nohup 启动 Quick Tunnel（你指定的命令）

### 5.1 启动

```bash
mkdir -p ~/logs

# 先清掉可能残留的同名进程（按需）
pkill -f 'cloudflared tunnel --url http://127.0.0.1:8080' || true

nohup cloudflared tunnel --url http://127.0.0.1:8080 --no-autoupdate \
  > ~/logs/cloudflared-8080.log 2>&1 &

echo $! > ~/logs/cloudflared-8080.pid
echo "PID=$(cat ~/logs/cloudflared-8080.pid)"
```

参数说明：

| 参数 | 含义 |
|---|---|
| `tunnel --url http://127.0.0.1:8080` | Quick Tunnel，把公网流量转到本机 8080 |
| `--no-autoupdate` | 禁止自动升级，避免无人值守时二进制被替换 |
| `nohup ... &` | 终端断开后进程继续跑 |

### 5.2 获取公网 URL

```bash
# 等待几秒让隧道建连
sleep 3
grep -Eo 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' ~/logs/cloudflared-8080.log | tail -n 1
```

日志中典型片段类似：

```text
+--------------------------------------------------------------------------------------------+
|  Your quick Tunnel has been created! Visit it at (it may take some time to be reachable):  |
|  https://random-words-xxxx.trycloudflare.com                                              |
+--------------------------------------------------------------------------------------------+
```

### 5.3 外网验证

```bash
PUBLIC_URL=$(grep -Eo 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' ~/logs/cloudflared-8080.log | tail -n 1)
echo "PUBLIC_URL=$PUBLIC_URL"

curl -sS "$PUBLIC_URL/healthz"
curl -sSI "$PUBLIC_URL/" | head
```

在任意外网机器浏览器打开 `$PUBLIC_URL` 也应看到 Nginx 首页。

> 说明：外网访问走的是 Cloudflare 边缘节点，**不是**直接访问 `1.1.1.1:8080`。  
> 只要出站隧道正常，即使机器防火墙未放行 8080，公网仍可通过 trycloudflare 域名访问。

### 5.4 查看状态 / 停止

```bash
# 状态
ps -fp "$(cat ~/logs/cloudflared-8080.pid)"
tail -n 50 ~/logs/cloudflared-8080.log

# 停止
kill "$(cat ~/logs/cloudflared-8080.pid)" 2>/dev/null || \
  pkill -f 'cloudflared tunnel --url http://127.0.0.1:8080'
```

---

## 6. 推荐：systemd 托管（比 nohup 更稳）

生产或长期演示建议用 systemd，崩溃可自动拉起。

```bash
sudo tee /etc/systemd/system/cloudflared-quick-8080.service >/dev/null <<'EOF'
[Unit]
Description=Cloudflared Quick Tunnel to local nginx:8080
After=network-online.target nginx.service
Wants=network-online.target

[Service]
Type=simple
User=root
ExecStart=/usr/local/bin/cloudflared tunnel --url http://127.0.0.1:8080 --no-autoupdate
Restart=on-failure
RestartSec=5
LimitNOFILE=65535

# 日志走 journald
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
EOF

# 若 cloudflared 不在 /usr/local/bin，先 which cloudflared 再改 ExecStart
sudo systemctl daemon-reload
sudo systemctl enable --now cloudflared-quick-8080.service
sudo journalctl -u cloudflared-quick-8080.service -f
```

从 journal 中同样可 grep `trycloudflare.com` 拿到 URL。

---

## 7. 一键脚本（可选）

保存为 `~/bin/start-cf-nginx-tunnel.sh`：

```bash
#!/usr/bin/env bash
set -euo pipefail

LOG_DIR="${HOME}/logs"
mkdir -p "$LOG_DIR"
LOG_FILE="${LOG_DIR}/cloudflared-8080.log"
PID_FILE="${LOG_DIR}/cloudflared-8080.pid"

# 本地服务探活
if ! curl -fsS http://127.0.0.1:8080/healthz >/dev/null; then
  echo "[ERR] nginx 未在 127.0.0.1:8080 就绪，请先启动 nginx" >&2
  exit 1
fi

if [[ -f "$PID_FILE" ]] && kill -0 "$(cat "$PID_FILE")" 2>/dev/null; then
  echo "[INFO] 已在运行 PID=$(cat "$PID_FILE")"
else
  : > "$LOG_FILE"
  nohup cloudflared tunnel --url http://127.0.0.1:8080 --no-autoupdate \
    >"$LOG_FILE" 2>&1 &
  echo $! > "$PID_FILE"
  echo "[INFO] started PID=$(cat "$PID_FILE")"
fi

for i in $(seq 1 30); do
  URL=$(grep -Eo 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' "$LOG_FILE" | tail -n 1 || true)
  if [[ -n "${URL}" ]]; then
    echo "[OK] PUBLIC_URL=${URL}"
    exit 0
  fi
  sleep 1
done

echo "[ERR] 未在日志中解析到 trycloudflare URL，请检查：tail -n 100 $LOG_FILE" >&2
exit 2
```

```bash
chmod +x ~/bin/start-cf-nginx-tunnel.sh
~/bin/start-cf-nginx-tunnel.sh
```

---

## 8. 排障清单

| 现象 | 排查 |
|---|---|
| 日志无 URL | 出站被墙/代理；检查 DNS、`curl https://cloudflare.com` |
| 502 / Bad Gateway | Nginx 没起来或未听 8080：`curl 127.0.0.1:8080/healthz` |
| 连接后秒退 | 二进制权限/架构错误；`cloudflared --version` |
| URL 能开但内容不对 | Nginx root/站点配置错误；看 `local-8080.access.log` |
| 重启后 URL 变了 | Quick Tunnel 特性；要固定域名请上 Named Tunnel |
| 本机 `1.1.1.1:8080` 不通 | **正常**：我们故意只绑 127.0.0.1 |

调试命令：

```bash
ss -lntp | grep 8080
curl -v http://127.0.0.1:8080/healthz
tail -n 100 ~/logs/cloudflared-8080.log
# systemd 场景：
sudo journalctl -u cloudflared-quick-8080.service -n 100 --no-pager
```

---

## 9. 安全加固建议

1. **仅本机监听**：`listen 127.0.0.1:8080`。
2. **URL 保密**：Quick Tunnel 无密码，等同公开分享链接。
3. **Nginx 加基础鉴权**（可选）：

```nginx
location / {
    auth_basic "restricted";
    auth_basic_user_file /etc/nginx/.htpasswd;
    try_files $uri $uri/ =404;
}
```

```bash
sudo apt install -y apache2-utils   # 或 httpd-tools
sudo htpasswd -c /etc/nginx/.htpasswd demo
sudo nginx -t && sudo systemctl reload nginx
```

4. **不要把敏感后台、管理接口直接挂到 Quick Tunnel**。
5. **临时用完即停**：`kill` / `systemctl stop`。
6. 长期对外服务：改用 **Cloudflare Named Tunnel + Access 策略（SSO/OTP）+ 自定义域名**。

---

## 10. 从 Quick Tunnel 升级到 Named Tunnel（概要）

若需要固定域名（例如 `app.example.com`）：

1. 注册/登录 Cloudflare，域名 NS 托管到 Cloudflare。
2. `cloudflared tunnel login`
3. `cloudflared tunnel create my-nginx`
4. 配置 `~/.cloudflared/config.yml`，`ingress` 指向 `http://127.0.0.1:8080`
5. `cloudflared tunnel route dns my-nginx app.example.com`
6. `cloudflared tunnel run my-nginx`（或 `cloudflared service install`）

完整 Named Tunnel 文档以官方为准：  
https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/

---

## 11. 验收清单

- [ ] `curl http://127.0.0.1:8080/healthz` → `ok`
- [ ] `cloudflared --version` 正常
- [ ] nohup/systemd 进程存活
- [ ] 日志中出现 `https://*.trycloudflare.com`
- [ ] 外网 `curl $PUBLIC_URL/healthz` → `ok`
- [ ] 确认未对公网开放 `0.0.0.0:8080`（`ss -lntp | grep 8080` 仅见 127.0.0.1）

---

## 12. 快速命令备忘

```bash
# 本地探活
curl -sS http://127.0.0.1:8080/healthz

# 你指定的启动方式
nohup cloudflared tunnel --url http://127.0.0.1:8080 --no-autoupdate \
  > ~/logs/cloudflared-8080.log 2>&1 &

# 取公网地址
grep -Eo 'https://[a-zA-Z0-9.-]+\.trycloudflare\.com' ~/logs/cloudflared-8080.log | tail -n1

# 停止
pkill -f 'cloudflared tunnel --url http://127.0.0.1:8080'
```

---

**文档维护**：2026-08-03 初版。若你后续提供 OS 发行版、是否已有 Cloudflare 账号、是否要固定域名，可再出 Named Tunnel + Access 的生产版文档。
