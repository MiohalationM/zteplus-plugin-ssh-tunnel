# ZTEPlus SSH 内网穿透插件 (`ssh-tunnel`)

面向 ZTEPlus v2.1+（RPKG v1.1）的**免服务端安装通用 SSH 反向穿透网关**：利用任意一台带 OpenSSH 的 Linux VPS，配合 Cloudflare Tunnel / Caddy / Nginx / 1Panel / 宝塔或纯 SSH 本地跳板，出门在外也能安全访问家里的 **ZTEPlus 面板**、**中兴原厂后台**、**路由器 SSH 开发环境**、**Home Assistant**、**飞牛 / 群晖 NAS** 以及任意局域网 HTTP / WebSocket / TCP 服务。

## 核心亮点

- **VPS 服务端零安装**：直接使用任意 Linux 服务器自带的 `sshd`，无需部署 `frps` 或第三方专有服务端；支持无 Shell 权限的最小权限隧道账号（`nologin` + `restrict,port-forwarding,permitlisten="127.0.0.1:..."`）。
- **零特权、不破坏原厂 FFE 硬件加速**：`privileged: false`，不创建 TUN 网卡，不改原厂防火墙与 `ip_forward`，家里无需公网 IP 或入站端口转发。
- **开箱即用预设 + 全屋设备快选**：
  - 预置 **ZTEPlus 面板 (`:9099`)**、**中兴原厂后台 (`:80`)**、**路由器 SSH (`:22`)** 三条规则，并支持 **Home Assistant**、**NAS（fnOS / DSM / Alist）**、**自定义 HTTP(S)**、**纯 TCP（RDP / SSH / VNC）** 一键添加；
  - 通过 RPKG v1.1 `devices:read` 直接从路由器局域网在线设备列表选择目标 IP。
- **针对中兴路由器的深度适配**：
  - **ZTEPlus `:9099`**：透传外部域名 `Host` 满足同源校验，默认拦截远程 `/api/v1/mcp` 与 `/api/v1/ha/*`（可按需勾选放行），HTTPS 场景自动补齐 `Secure` Cookie；
  - **中兴原厂 `:80`**：自动改写 `Host` / `Origin` / `Referer` 与重定向地址，完美适配原厂 `cspd` 后台。
- **多重零信任安全防线**：
  - 强制 **SSH HostKey 指纹锁定（TOFU）** 防中间人攻击，路由器本地自动生成 `0600` Ed25519 私钥；
  - 远端默认仅允许绑定 `127.0.0.1`；
  - **高危规则限时自动关门（TTL）**：原厂后台、路由器 SSH、电脑 RDP 支持一键开启 15 分钟 / 30 分钟 / 2 小时后自动关闭；
  - **可选内建 2FA 门禁**：面向未使用 Cloudflare Zero Trust Access 的国内 VPS 用户，内置纯 Go 标准库 RFC 6238 TOTP（支持 Apple 密码 / Google Authenticator 扫码）与独立密码门禁，并支持一键注销全部远程登录态。
- **极致体积复用（RPKG v1.1 Multi-call）**：
  - 遵循 `applet/` 规范，合入官方共享运行时 [`zteplus-box`](https://github.com/MiohalationM/zteplus-plugin-box) 后，**薄壳变体 `ssh-tunnel-*-arm64-shared.rpkg` 仅约 15 KiB**，与其余官方插件共享代码页；
  - 后台管理界面采用 `web_ui.unix_socket: true`，路由器本地零新增监听端口；接入 `events:sub` 监听宽带重拨秒级重连、`summary:write` 卡片直显与 `notify` 断线推送。

## 推荐安全接入方式

1. **最安全（推荐）：路由器 SSH 隧道 + VPS 运行 `cloudflared` + Cloudflare Zero Trust Access**
   - 路由器通过 SSH 隧道直连你线路最好的 VPS `127.0.0.1:19099` / `19080`，VPS 本机跑 `cloudflared` 对接你的 Cloudflare 域名。
   - **VPS 公网无需开放 80/443 端口**，由 Cloudflare Access 在边缘拦截未授权流量（邮箱 OTP / GitHub / Face ID Passkey），且免去路由器直连 CF 节点丢包与大体积二进制困扰。
2. **国内 VPS + 已备案域名（Caddy / Nginx / 1Panel / 宝塔）**
   - 插件向导一键生成含 `Host $host` 与 WebSocket 头的反代配置；**请同时开启插件内建的 TOTP 安全门禁**，避免原厂后台或内网服务裸奔公网。
3. **无域名纯 SSH 开发与远程工具箱**
   - 插件向导一键生成 `~/.ssh/config` `ProxyJump` 配置（出门直接 `ssh zte-home` 开发调试）与 `ssh -L` 端口映射（配合 `zteplus-tool ctl --url http://127.0.0.1:19099` 远程诊断）。

## 开发与验证

```bash
# 离线单测（含内建 SSH 服务端、HTTP/WS/TCP 隧道、TOTP 门禁、Unix Socket 与 -race）
CGO_ENABLED=1 go test -race -count=1 ./...

# 完整离线验证（格式检查、交叉编译、双次可复现打包、Go + Python 双端验签）
bash verify.sh

# 仅构建双变体 .rpkg（独立包 + 共享薄壳）
bash pack.sh --variant both --out-dir ./dist
```

## 开源许可

- 本仓库源码采用 [MIT License](LICENSE)。
- 第三方依赖许可声明见 [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt)。
