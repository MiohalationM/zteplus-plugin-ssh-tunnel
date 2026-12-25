package applet

import (
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// buildGuideBundle renders copy-ready setup snippets for VPS SSH hardening,
// Cloudflare Tunnel (cloudflared), Caddy, Nginx/1Panel, and local SSH ProxyJump.
func buildGuideBundle(cfg Config, pubKey string, now time.Time) GuideBundle {
	host := cfg.Server.Host
	if host == "" {
		host = "your-vps.example.com"
	}
	port := cfg.Server.Port
	if port <= 0 {
		port = 22
	}
	user := cfg.Server.User
	if user == "" {
		user = "zte-tunnel"
	}
	domain := cfg.Server.PublicDomain
	if domain == "" {
		domain = cfg.Wildcard.BaseDomain
	}
	if domain == "" {
		domain = "example.com"
	}

	authLine := buildAuthorizedKeysLineWithWildcard(pubKey, cfg.Routes, cfg.Wildcard)
	hasPublicBind := false
	for _, r := range cfg.Routes {
		if r.Enabled && r.RemoteBind == "0.0.0.0" {
			hasPublicBind = true
			break
		}
	}

	return GuideBundle{
		AuthorizedKeysLine: authLine,
		VPSSetupScript:     renderVPSSetupScript(user, authLine, hasPublicBind),
		CloudflaredYAML:    renderCloudflaredYAML(cfg.Routes, cfg.Wildcard, domain),
		Caddyfile:          renderCaddyfile(cfg.Routes, cfg.Wildcard, domain),
		NginxConf:          renderNginxConf(cfg.Routes, cfg.Wildcard, domain),
		SSHJumpConfig:      renderSSHJumpConfig(host, port, cfg.Routes, cfg.Wildcard),
		HasPublicBind:      hasPublicBind,
		GeneratedAt:        now.UTC().Format(time.RFC3339),
	}
}

func routeFQDN(r Route, domain string) string {
	sub := strings.TrimSpace(r.Subdomain)
	if sub == "" {
		sub = r.ID
	}
	return sub + "." + domain
}

func formatRemoteEndpoint(bind string, port int) string {
	bind = strings.TrimSpace(bind)
	if bind == "" {
		bind = "127.0.0.1"
	}
	return net.JoinHostPort(bind, strconv.Itoa(port))
}

func renderVPSSetupScript(user, authLine string, hasPublicBind bool) string {
	gateway := "no"
	if hasPublicBind {
		gateway = "clientspecified"
	}
	return fmt.Sprintf(`# 在 VPS 上以 root 执行一次（创建无 Shell 权限的最小权限隧道账号）
set -eu
TUNNEL_USER='%s'
if [ "$TUNNEL_USER" = "root" ]; then
  echo "拒绝修改 root 账号；请使用专用 nologin 隧道账号（例如 zte-tunnel）。" >&2
  exit 1
fi
if id -u "$TUNNEL_USER" >/dev/null 2>&1; then
  CUR_SHELL="$(getent passwd "$TUNNEL_USER" 2>/dev/null | cut -d: -f7 || true)"
  case "$CUR_SHELL" in
    */nologin|*/false) ;;
    *)
      echo "拒绝覆盖已有可登录账号 ${TUNNEL_USER}（shell: ${CUR_SHELL:-unknown}）；请改用专用 nologin 隧道账号。" >&2
      exit 1
      ;;
  esac
else
  useradd -m -s /usr/sbin/nologin "$TUNNEL_USER"
fi

SSH_DIR="/home/${TUNNEL_USER}/.ssh"
AK="${SSH_DIR}/authorized_keys"
install -d -m 700 -o "$TUNNEL_USER" -g "$TUNNEL_USER" "$SSH_DIR"
touch "$AK"
TMP_AK="$(mktemp "${SSH_DIR}/.authorized_keys.tmp.XXXXXX")"
# 仅更新由 zteplus-ssh-tunnel 管理的授权行，保留文件内其余无关公钥
(grep -v 'zteplus-ssh-tunnel' "$AK" || true) > "$TMP_AK"
cat <<'EOF' >> "$TMP_AK"
%s
EOF
chown "${TUNNEL_USER}:${TUNNEL_USER}" "$TMP_AK"
chmod 600 "$TMP_AK"
mv -f "$TMP_AK" "$AK"

# 建议写入 /etc/ssh/sshd_config.d/zteplus-tunnel.conf（防止断网后旧端口长时间占用）
cat <<'EOF' > /etc/ssh/sshd_config.d/zteplus-tunnel.conf
Match User %s
    AllowTcpForwarding remote
    GatewayPorts %s
    X11Forwarding no
    AllowAgentForwarding no
    PermitTTY no
    ClientAliveInterval 20
    ClientAliveCountMax 3
EOF

sshd -t && (systemctl reload sshd 2>/dev/null || systemctl reload ssh 2>/dev/null || service ssh reload)
`,
		user,
		authLine,
		user, gateway,
	)
}

func renderCloudflaredYAML(routes []Route, wc WildcardConfig, domain string) string {
	var b strings.Builder
	b.WriteString("# 推荐方案：在 VPS 上运行 cloudflared（VPS 公网无需开放 80/443，配合 Cloudflare Zero Trust Access 最安全）\n")
	b.WriteString("# 1. 在 Cloudflare Zero Trust -> Networks -> Tunnels 创建隧道并在 VPS 安装运行\n")
	b.WriteString("# 2. 可在控制台 Public Hostname 逐条添加以下映射，或写入 /etc/cloudflared/config.yml：\n\n")
	b.WriteString("tunnel: <YOUR_TUNNEL_ID>\n")
	b.WriteString("credentials-file: /etc/cloudflared/<YOUR_TUNNEL_ID>.json\n\n")
	b.WriteString("ingress:\n")
	httpCount := 0
	for _, r := range routes {
		if !r.Enabled || r.Mode != "http" {
			continue
		}
		httpCount++
		fqdn := routeFQDN(r, domain)
		endpoint := formatRemoteEndpoint(r.RemoteBind, r.RemotePort)
		b.WriteString(fmt.Sprintf("  # %s -> %s:%d\n", r.Name, r.TargetHost, r.TargetPort))
		b.WriteString(fmt.Sprintf("  - hostname: %s\n", fqdn))
		b.WriteString(fmt.Sprintf("    service: http://%s\n", endpoint))
	}
	if wc.Enabled && wc.BaseDomain != "" {
		httpCount++
		port := wc.RemotePort
		if port == 0 {
			port = defaultWildcardPort
		}
		endpoint := formatRemoteEndpoint(wc.RemoteBind, port)
		b.WriteString(fmt.Sprintf("  # 单端口泛域名入口：*.%s（仅放行你在插件中勾选启用的子域名，其余返回 404）\n", wc.BaseDomain))
		for _, svc := range wc.Services {
			if svc.Enabled {
				target := "插件动态端口"
				if svc.PluginID == "" {
					target = net.JoinHostPort(svc.TargetHost, strconv.Itoa(svc.TargetPort))
				}
				b.WriteString(fmt.Sprintf("  #   - %s.%s -> %s (%s)\n", svc.Subdomain, wc.BaseDomain, svc.Name, target))
			}
		}
		b.WriteString(fmt.Sprintf("  - hostname: \"*.%s\"\n", wc.BaseDomain))
		b.WriteString(fmt.Sprintf("    service: http://%s\n", endpoint))
	}
	if httpCount == 0 {
		b.WriteString("  # （尚未启用 HTTP 类型的转发规则或泛域名入口）\n")
	}
	b.WriteString("  - service: http_status:404\n\n")
	b.WriteString("# 安全提示：在 Cloudflare Zero Trust -> Access -> Applications 中为上述域名添加保护策略\n")
	b.WriteString("# （例如仅允许你自己的邮箱 OTP / GitHub / Passkey 登录）；配置 CF Access 后可关闭插件内建门禁。\n")
	return b.String()
}

func renderCaddyfile(routes []Route, wc WildcardConfig, domain string) string {
	var b strings.Builder
	b.WriteString("# Caddy 自动 HTTPS 反代配置（/etc/caddy/Caddyfile）\n")
	b.WriteString("# 说明：Caddy 默认透传外部 Host 与 WebSocket；若前面套了 Cloudflare，建议在防火墙仅放行 CF 回源 IP 或开启 mTLS。\n")
	b.WriteString("# 若未使用 Cloudflare Access，请务必开启插件自带的「安全门禁（TOTP/密码）」。\n\n")
	httpCount := 0
	for _, r := range routes {
		if !r.Enabled || r.Mode != "http" {
			continue
		}
		httpCount++
		fqdn := routeFQDN(r, domain)
		endpoint := formatRemoteEndpoint(r.RemoteBind, r.RemotePort)
		b.WriteString(fmt.Sprintf("# %s\n%s {\n", r.Name, fqdn))
		b.WriteString(fmt.Sprintf("    reverse_proxy %s {\n", endpoint))
		b.WriteString("        flush_interval -1\n")
		b.WriteString("    }\n}\n\n")
	}
	if wc.Enabled && wc.BaseDomain != "" {
		httpCount++
		port := wc.RemotePort
		if port == 0 {
			port = defaultWildcardPort
		}
		endpoint := formatRemoteEndpoint(wc.RemoteBind, port)
		b.WriteString(fmt.Sprintf("# 单端口泛域名入口（需为 *.%s 配置 DNS-01 泛域名证书）\n", wc.BaseDomain))
		b.WriteString(fmt.Sprintf("*.%s {\n", wc.BaseDomain))
		b.WriteString("    # tls {\n    #     dns cloudflare {env.CF_API_TOKEN}\n    # }\n")
		b.WriteString(fmt.Sprintf("    reverse_proxy %s {\n", endpoint))
		b.WriteString("        flush_interval -1\n")
		b.WriteString("    }\n}\n\n")
	}
	if httpCount == 0 {
		b.WriteString("# （尚未启用 HTTP 类型的转发规则或泛域名入口）\n")
	}
	return b.String()
}

func renderNginxConf(routes []Route, wc WildcardConfig, domain string) string {
	var b strings.Builder
	b.WriteString("# Nginx / 1Panel / 宝塔反代核心片段（请配合 HTTPS 证书使用）\n")
	b.WriteString("# 关键：必须保留 proxy_set_header Host $host（满足 ZTEPlus 同源校验）与 Upgrade/Connection（支持 Home Assistant / NAS WebSocket）。\n\n")
	httpCount := 0
	writeServerBlock := func(label, serverName, bind string, port int, note string) {
		endpoint := formatRemoteEndpoint(bind, port)
		b.WriteString(fmt.Sprintf("# %s\nserver {\n", label))
		b.WriteString("    listen 443 ssl http2;\n")
		b.WriteString(fmt.Sprintf("    server_name %s;\n", serverName))
		if note != "" {
			b.WriteString(fmt.Sprintf("    # %s\n", note))
		}
		b.WriteString("    # ssl_certificate     /path/to/fullchain.pem;\n")
		b.WriteString("    # ssl_certificate_key /path/to/privkey.pem;\n\n")
		b.WriteString("    client_max_body_size 256m;\n\n")
		b.WriteString("    location / {\n")
		b.WriteString(fmt.Sprintf("        proxy_pass http://%s;\n", endpoint))
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Host $host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		b.WriteString("        proxy_buffering off;\n")
		b.WriteString("        proxy_read_timeout 3600s;\n")
		b.WriteString("    }\n}\n\n")
	}
	for _, r := range routes {
		if !r.Enabled || r.Mode != "http" {
			continue
		}
		httpCount++
		writeServerBlock(r.Name, routeFQDN(r, domain), r.RemoteBind, r.RemotePort, "")
	}
	if wc.Enabled && wc.BaseDomain != "" {
		httpCount++
		port := wc.RemotePort
		if port == 0 {
			port = defaultWildcardPort
		}
		writeServerBlock(
			"单端口泛域名入口",
			"*."+wc.BaseDomain,
			wc.RemoteBind,
			port,
			fmt.Sprintf("请使用 *.%s 泛域名 SSL 证书；未勾选的子域名会自动返回 404", wc.BaseDomain),
		)
	}
	if httpCount == 0 {
		b.WriteString("# （尚未启用 HTTP 类型的转发规则或泛域名入口）\n")
	}
	return b.String()
}

func renderSSHJumpConfig(host string, port int, routes []Route, wc WildcardConfig) string {
	var b strings.Builder
	b.WriteString("# 无域名应急访问 / 远程 SSH 开发 / 远程使用 zteplus-tool ctl\n")
	b.WriteString("# 提示：以下命令使用你自己的日常 VPS SSH 登录账号（非受限 nologin 隧道账号）。\n\n")

	var forwards []string
	var sshPort, panelPort int
	seenPort := map[string]bool{}
	addForward := func(bind string, rPort int) {
		remote := formatRemoteEndpoint(bind, rPort)
		if seenPort[remote] {
			return
		}
		seenPort[remote] = true
		forwards = append(forwards, fmt.Sprintf("-L 127.0.0.1:%d:%s", rPort, remote))
	}
	for _, r := range routes {
		if !r.Enabled {
			continue
		}
		addForward(r.RemoteBind, r.RemotePort)
		if r.Preset == "router_ssh" || (r.Mode == "tcp" && r.TargetPort == 22) {
			sshPort = r.RemotePort
		}
		if r.Preset == "zteplus" || r.TargetPort == 9099 {
			panelPort = r.RemotePort
		}
	}
	if wc.Enabled && wc.RemotePort >= 1024 && wc.RemotePort <= 65535 {
		addForward(wc.RemoteBind, wc.RemotePort)
	}

	b.WriteString("# 1) 一条命令将路由器穿透端口安全映射到本地电脑：\n")
	portFlag := ""
	if port != 22 {
		portFlag = fmt.Sprintf(" -p %d", port)
	}
	if len(forwards) > 0 {
		b.WriteString(fmt.Sprintf("ssh -N%s %s <你的VPS账号>@%s\n\n", portFlag, strings.Join(forwards, " "), host))
	} else {
		b.WriteString("# （尚未启用任何转发规则或泛域名入口）\n\n")
	}

	if panelPort > 0 {
		b.WriteString("# 2) 远程使用 ZTEPlus 工具箱 CLI（zteplus-tool ctl）：\n")
		b.WriteString(fmt.Sprintf("# 浏览器直接打开 http://127.0.0.1:%d 访问面板；\n", panelPort))
		b.WriteString(fmt.Sprintf("zteplus-tool ctl login --url http://127.0.0.1:%d --token <MCP_TOKEN>\n", panelPort))
		b.WriteString("zteplus-tool ctl status\n\n")
	}

	if sshPort > 0 {
		b.WriteString("# 3) 写入 ~/.ssh/config 实现出门直接 `ssh zte-home` 进路由器开发调试：\n")
		b.WriteString("Host my-vps\n")
		b.WriteString(fmt.Sprintf("  HostName %s\n", host))
		if port != 22 {
			b.WriteString(fmt.Sprintf("  Port %d\n", port))
		}
		b.WriteString("  User <你的VPS账号>\n\n")
		b.WriteString("Host zte-home\n")
		b.WriteString("  HostName 127.0.0.1\n")
		b.WriteString(fmt.Sprintf("  Port %d\n", sshPort))
		b.WriteString("  User Z500_w9bZ\n")
		b.WriteString("  IdentityFile ~/Documents/ZTEPlus/keys/zteplus_ed25519\n")
		b.WriteString("  ProxyJump my-vps\n")
	}
	return b.String()
}
