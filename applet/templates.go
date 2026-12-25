package applet

import (
	"fmt"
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
		if r.RemoteBind == "0.0.0.0" {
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

func renderVPSSetupScript(user, authLine string, hasPublicBind bool) string {
	gateway := "no"
	if hasPublicBind {
		gateway = "clientspecified"
	}
	return fmt.Sprintf(`# 在 VPS 上以 root 执行一次（创建无 Shell 权限的最小权限隧道账号）
id -u %s >/dev/null 2>&1 || useradd -m -s /usr/sbin/nologin %s
install -d -m 700 -o %s -g %s /home/%s/.ssh

cat <<'EOF' > /home/%s/.ssh/authorized_keys
%s
EOF
chown %s:%s /home/%s/.ssh/authorized_keys
chmod 600 /home/%s/.ssh/authorized_keys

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
		user, user,
		user, user, user,
		user, authLine,
		user, user, user,
		user,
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
		if r.Mode != "http" {
			continue
		}
		httpCount++
		fqdn := routeFQDN(r, domain)
		b.WriteString(fmt.Sprintf("  # %s -> %s:%d\n", r.Name, r.TargetHost, r.TargetPort))
		b.WriteString(fmt.Sprintf("  - hostname: %s\n", fqdn))
		b.WriteString(fmt.Sprintf("    service: http://127.0.0.1:%d\n", r.RemotePort))
	}
	if wc.Enabled && wc.BaseDomain != "" {
		httpCount++
		port := wc.RemotePort
		if port == 0 {
			port = defaultWildcardPort
		}
		b.WriteString(fmt.Sprintf("  # 单端口泛域名入口：*.%s（仅放行你在插件中勾选启用的子域名，其余返回 404）\n", wc.BaseDomain))
		for _, svc := range wc.Services {
			if svc.Enabled {
				b.WriteString(fmt.Sprintf("  #   - %s.%s -> %s (%s:%d)\n", svc.Subdomain, wc.BaseDomain, svc.Name, svc.TargetHost, svc.TargetPort))
			}
		}
		b.WriteString(fmt.Sprintf("  - hostname: \"*.%s\"\n", wc.BaseDomain))
		b.WriteString(fmt.Sprintf("    service: http://127.0.0.1:%d\n", port))
	}
	if httpCount == 0 {
		b.WriteString("  # （尚未配置 HTTP 类型的转发规则或泛域名入口）\n")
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
		if r.Mode != "http" {
			continue
		}
		httpCount++
		fqdn := routeFQDN(r, domain)
		b.WriteString(fmt.Sprintf("# %s\n%s {\n", r.Name, fqdn))
		b.WriteString(fmt.Sprintf("    reverse_proxy 127.0.0.1:%d {\n", r.RemotePort))
		b.WriteString("        flush_interval -1\n")
		b.WriteString("    }\n}\n\n")
	}
	if wc.Enabled && wc.BaseDomain != "" {
		httpCount++
		port := wc.RemotePort
		if port == 0 {
			port = defaultWildcardPort
		}
		b.WriteString(fmt.Sprintf("# 单端口泛域名入口（需为 *.%s 配置 DNS-01 泛域名证书）\n", wc.BaseDomain))
		b.WriteString(fmt.Sprintf("*.%s {\n", wc.BaseDomain))
		b.WriteString("    # tls {\n    #     dns cloudflare {env.CF_API_TOKEN}\n    # }\n")
		b.WriteString(fmt.Sprintf("    reverse_proxy 127.0.0.1:%d {\n", port))
		b.WriteString("        flush_interval -1\n")
		b.WriteString("    }\n}\n\n")
	}
	if httpCount == 0 {
		b.WriteString("# （尚未配置 HTTP 类型的转发规则或泛域名入口）\n")
	}
	return b.String()
}

func renderNginxConf(routes []Route, wc WildcardConfig, domain string) string {
	var b strings.Builder
	b.WriteString("# Nginx / 1Panel / 宝塔反代核心片段（请配合 HTTPS 证书使用）\n")
	b.WriteString("# 关键：必须保留 proxy_set_header Host $host（满足 ZTEPlus 同源校验）与 Upgrade/Connection（支持 Home Assistant / NAS WebSocket）。\n\n")
	httpCount := 0
	writeServerBlock := func(label, serverName string, port int, note string) {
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
		b.WriteString(fmt.Sprintf("        proxy_pass http://127.0.0.1:%d;\n", port))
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
		if r.Mode != "http" {
			continue
		}
		httpCount++
		writeServerBlock(r.Name, routeFQDN(r, domain), r.RemotePort, "")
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
			port,
			fmt.Sprintf("请使用 *.%s 泛域名 SSL 证书；未勾选的子域名会自动返回 404", wc.BaseDomain),
		)
	}
	if httpCount == 0 {
		b.WriteString("# （尚未配置 HTTP 类型的转发规则或泛域名入口）\n")
	}
	return b.String()
}

func renderSSHJumpConfig(host string, port int, routes []Route, wc WildcardConfig) string {
	var b strings.Builder
	b.WriteString("# 无域名应急访问 / 远程 SSH 开发 / 远程使用 zteplus-tool ctl\n")
	b.WriteString("# 提示：以下命令使用你自己的日常 VPS SSH 登录账号（非受限 nologin 隧道账号）。\n\n")

	var forwards []string
	var sshPort, panelPort int
	seenPort := map[int]bool{}
	for _, r := range routes {
		if !seenPort[r.RemotePort] {
			forwards = append(forwards, fmt.Sprintf("-L 127.0.0.1:%d:127.0.0.1:%d", r.RemotePort, r.RemotePort))
			seenPort[r.RemotePort] = true
		}
		if r.Preset == "router_ssh" || (r.Mode == "tcp" && r.TargetPort == 22) {
			sshPort = r.RemotePort
		}
		if r.Preset == "zteplus" || r.TargetPort == 9099 {
			panelPort = r.RemotePort
		}
	}
	if wc.Enabled && wc.RemotePort >= 1024 && wc.RemotePort <= 65535 && !seenPort[wc.RemotePort] {
		forwards = append(forwards, fmt.Sprintf("-L 127.0.0.1:%d:127.0.0.1:%d", wc.RemotePort, wc.RemotePort))
	}

	b.WriteString("# 1) 一条命令将路由器穿透端口安全映射到本地电脑：\n")
	portFlag := ""
	if port != 22 {
		portFlag = fmt.Sprintf(" -p %d", port)
	}
	if len(forwards) > 0 {
		b.WriteString(fmt.Sprintf("ssh -N%s %s <你的VPS账号>@%s\n\n", portFlag, strings.Join(forwards, " "), host))
	} else {
		b.WriteString(fmt.Sprintf("ssh -N%s -L 127.0.0.1:19099:127.0.0.1:19099 <你的VPS账号>@%s\n\n", portFlag, host))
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
