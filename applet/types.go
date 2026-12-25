package applet

import "time"

const (
	pluginID            = "ssh-tunnel"
	maxRoutes           = 32
	maxIngressServices  = 32
	defaultWildcardBind = "127.0.0.1"
	defaultWildcardPort = 19443
	minFreeFlash        = 2_621_440 // 2.5 MiB hard floor matching ZTEPlus policy
	lanIPSentinel       = "__LAN_IP__"
	gateCookieName      = "__zteplus_tunnel_gate"
	gatePathPrefix      = "/__zte_gate"
)

// Config is the persisted non-secret configuration stored in config.json.
type Config struct {
	Version  int            `json:"version"`
	Enabled  bool           `json:"enabled"`
	Server   ServerConfig   `json:"server"`
	Gate     GateSettings   `json:"gate"`
	Routes   []Route        `json:"routes"`
	Wildcard WildcardConfig `json:"wildcard"`
}

// WildcardConfig configures single-port Host-based wildcard ingress multiplexing.
type WildcardConfig struct {
	Enabled               bool             `json:"enabled"`
	BaseDomain            string           `json:"base_domain,omitempty"`
	RemoteBind            string           `json:"remote_bind,omitempty"`
	RemotePort            int              `json:"remote_port,omitempty"`
	ExternalAuthConfirmed bool             `json:"external_auth_confirmed,omitempty"`
	Services              []IngressService `json:"services"`
}

// IngressService maps a single exact subdomain (<Subdomain>.<BaseDomain>) to a LAN/local service.
type IngressService struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	PluginID           string `json:"plugin_id,omitempty"`
	Subdomain          string `json:"subdomain"`
	Enabled            bool   `json:"enabled"`
	TargetScheme       string `json:"target_scheme,omitempty"` // "http" | "https"
	TargetHost         string `json:"target_host"`
	TargetPort         int    `json:"target_port"`
	RewriteHost        bool   `json:"rewrite_host"`
	BlockMCP           bool   `json:"block_mcp"`
	RequireGate        bool   `json:"require_gate"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
}

// Clone returns a deep copy of Config.
func (w WildcardConfig) Clone() WildcardConfig {
	out := w
	if len(w.Services) > 0 {
		out.Services = make([]IngressService, len(w.Services))
		copy(out.Services, w.Services)
	} else {
		out.Services = []IngressService{}
	}
	return out
}

// ServerConfig configures the remote SSH VPS endpoint.
type ServerConfig struct {
	Host             string `json:"host"`
	Port             int    `json:"port"`
	User             string `json:"user"`
	HostKeySHA256    string `json:"host_key_sha256"`
	HostKeyType      string `json:"host_key_type,omitempty"`
	KeepaliveSec     int    `json:"keepalive_sec"`
	KeepaliveMaxMiss int    `json:"keepalive_max_miss"`
	PublicDomain     string `json:"public_domain,omitempty"`
}

// GateSettings holds non-secret configuration for the optional built-in Zero-Trust HTTP Gate.
type GateSettings struct {
	Enabled       bool   `json:"enabled"`
	Mode          string `json:"mode"` // "totp" | "password" | "both"
	SessionHours  int    `json:"session_hours"`
	TrustCFHeader bool   `json:"trust_cf_header"`
	TOTPIssuer    string `json:"totp_issuer"`
}

// GateSecrets is persisted separately in secrets.json (0600) and never returned in status JSON.
type GateSecrets struct {
	PasswordHash string `json:"password_hash,omitempty"`
	TOTPSecret   string `json:"totp_secret,omitempty"`
	CookieKeyHex string `json:"cookie_key_hex,omitempty"`
}

// Route defines a single reverse tunnel forwarding rule over the SSH connection.
type Route struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Preset             string `json:"preset,omitempty"` // zteplus | stock_web | router_ssh | home_assistant | nas | http | tcp
	Enabled            bool   `json:"enabled"`
	Mode               string `json:"mode"` // "http" | "tcp"
	RemoteBind         string `json:"remote_bind"`
	AllowPublicBind    bool   `json:"allow_public_bind,omitempty"`
	RemotePort         int    `json:"remote_port"`
	TargetScheme       string `json:"target_scheme,omitempty"` // "http" | "https" (http mode)
	TargetHost         string `json:"target_host"`
	TargetPort         int    `json:"target_port"`
	Subdomain          string `json:"subdomain,omitempty"`
	RewriteHost        bool   `json:"rewrite_host"`
	BlockMCP           bool   `json:"block_mcp"`
	InsecureSkipVerify bool   `json:"insecure_skip_verify,omitempty"`
	RequireGate        bool   `json:"require_gate"`
	ExpiresAt          string `json:"expires_at,omitempty"` // optional RFC3339 TTL auto-close timestamp
}

// Clone returns a deep copy of Config.
func (c Config) Clone() Config {
	out := c
	if len(c.Routes) > 0 {
		out.Routes = make([]Route, len(c.Routes))
		copy(out.Routes, c.Routes)
	} else {
		out.Routes = []Route{}
	}
	out.Wildcard = c.Wildcard.Clone()
	return out
}

// RouteStatus combines configured route fields with live runtime telemetry.
type RouteStatus struct {
	Route
	ResolvedTarget string `json:"resolved_target"`
	Listening      bool   `json:"listening"`
	ActiveConns    int64  `json:"active_conns"`
	TotalRequests  int64  `json:"total_requests"`
	RxBytes        int64  `json:"rx_bytes"`
	TxBytes        int64  `json:"tx_bytes"`
	RemainingSec   int64  `json:"remaining_sec,omitempty"`
	LastError      string `json:"last_error,omitempty"`
}

// GatePublicStatus exposes safe gate metadata without secrets.
type GatePublicStatus struct {
	GateSettings
	PasswordConfigured bool `json:"password_configured"`
	TOTPConfigured     bool `json:"totp_configured"`
}

// IngressServiceStatus combines configured wildcard ingress service fields with live counters.
type IngressServiceStatus struct {
	IngressService
	ResolvedTarget string `json:"resolved_target"`
	FQDN           string `json:"fqdn,omitempty"`
	TotalRequests  int64  `json:"total_requests"`
	RxBytes        int64  `json:"rx_bytes"`
	TxBytes        int64  `json:"tx_bytes"`
}

// WildcardStatus exposes single-port wildcard ingress runtime state.
type WildcardStatus struct {
	Enabled               bool                   `json:"enabled"`
	BaseDomain            string                 `json:"base_domain,omitempty"`
	RemoteBind            string                 `json:"remote_bind"`
	RemotePort            int                    `json:"remote_port"`
	ExternalAuthConfirmed bool                   `json:"external_auth_confirmed,omitempty"`
	Listening             bool                   `json:"listening"`
	ActiveCount           int                    `json:"active_count"`
	TotalRequests         int64                  `json:"total_requests"`
	LastError             string                 `json:"last_error,omitempty"`
	Services              []IngressServiceStatus `json:"services"`
}

// StatusResponse is returned by GET /api/status.
type StatusResponse struct {
	Enabled        bool             `json:"enabled"`
	State          string           `json:"state"` // disabled | unconfigured | connecting | connected | reconnecting | error
	Connected      bool             `json:"connected"`
	ConnectedAt    string           `json:"connected_at,omitempty"`
	UptimeSec      int64            `json:"uptime_sec,omitempty"`
	LatencyMs      int64            `json:"latency_ms,omitempty"`
	ReconnectCount int64            `json:"reconnect_count"`
	LastError      string           `json:"last_error,omitempty"`
	LANIP          string           `json:"lan_ip"`
	PublicKey      string           `json:"public_key"`
	AuthorizedLine string           `json:"authorized_keys_line"`
	Server         ServerConfig     `json:"server"`
	Gate           GatePublicStatus `json:"gate"`
	Routes         []RouteStatus    `json:"routes"`
	Wildcard       WildcardStatus   `json:"wildcard"`
	ActiveRoutes   int              `json:"active_routes"`
	TotalConns     int64            `json:"total_conns"`
	TotalRxBytes   int64            `json:"total_rx_bytes"`
	TotalTxBytes   int64            `json:"total_tx_bytes"`
	HostAPIAvail   bool             `json:"host_api_available"`
	Presets        []RoutePreset    `json:"presets"`
	ServerTime     string           `json:"server_time"`
}

// RoutePreset describes a 1-click community service template.
type RoutePreset struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Description         string `json:"description"`
	Mode                string `json:"mode"`
	DefaultRemotePort   int    `json:"default_remote_port"`
	DefaultTargetScheme string `json:"default_target_scheme,omitempty"`
	DefaultTargetHost   string `json:"default_target_host"`
	DefaultTargetPort   int    `json:"default_target_port"`
	DefaultSubdomain    string `json:"default_subdomain,omitempty"`
	RewriteHost         bool   `json:"rewrite_host"`
	BlockMCP            bool   `json:"block_mcp"`
	InsecureSkipVerify  bool   `json:"insecure_skip_verify,omitempty"`
	RequireGate         bool   `json:"require_gate"`
	NeedsDevicePick     bool   `json:"needs_device_pick"`
	SuggestTTLMin       int    `json:"suggest_ttl_min,omitempty"`
}

// LANDevice is a simplified device record returned from host_api /v1/devices.
type LANDevice struct {
	IP       string `json:"ip"`
	MAC      string `json:"mac"`
	Hostname string `json:"hostname,omitempty"`
	Alias    string `json:"alias,omitempty"`
	Vendor   string `json:"vendor,omitempty"`
	Online   bool   `json:"online"`
}

// HostPlugin is a sanitized read-only plugin entry returned from host_api /v1/plugins.
type HostPlugin struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Kind            string   `json:"kind"`
	Running         bool     `json:"running"`
	State           string   `json:"state"`
	WebUIPath       string   `json:"web_ui_path,omitempty"`
	DirectUIURL     string   `json:"direct_ui_url,omitempty"`
	ActiveAdminPort int      `json:"active_admin_port,omitempty"`
	LANPorts        []string `json:"lan_ports,omitempty"`
}

// ConnectionTestResult is returned by POST /api/server/test with precise Chinese diagnostics.
type ConnectionTestResult struct {
	OK            bool     `json:"ok"`
	Code          string   `json:"code"` // ok | invalid_config | unreachable | hostkey_mismatch | auth_rejected | permitlisten_denied | handshake_failed
	Message       string   `json:"message"`
	Detail        string   `json:"detail,omitempty"`
	LatencyMs     int64    `json:"latency_ms,omitempty"`
	HostKeyType   string   `json:"host_key_type,omitempty"`
	HostKeySHA256 string   `json:"host_key_sha256,omitempty"`
	TestedPorts   []string `json:"tested_ports,omitempty"`
	SkippedPorts  []string `json:"skipped_ports,omitempty"`
	RejectedPorts []string `json:"rejected_ports,omitempty"`
}

// HostKeyProbeResult is returned by POST /api/server/probe.
type HostKeyProbeResult struct {
	Host              string `json:"host"`
	Port              int    `json:"port"`
	KeyType           string `json:"key_type"`
	FingerprintSHA256 string `json:"fingerprint_sha256"`
	LatencyMs         int64  `json:"latency_ms"`
}

// GuideBundle contains ready-to-copy configuration snippets for multiple VPS/edge platforms.
type GuideBundle struct {
	AuthorizedKeysLine string `json:"authorized_keys_line"`
	VPSSetupScript     string `json:"vps_setup_script"`
	CloudflaredYAML    string `json:"cloudflared_yaml"`
	Caddyfile          string `json:"caddyfile"`
	NginxConf          string `json:"nginx_conf"`
	SSHJumpConfig      string `json:"ssh_jump_config"`
	HasPublicBind      bool   `json:"has_public_bind"`
	GeneratedAt        string `json:"generated_at"`
}

// builtinPresets returns the community preset catalog.
func builtinPresets() []RoutePreset {
	return []RoutePreset{
		{
			ID:                  "zteplus",
			Name:                "ZTEPlus 面板",
			Description:         "安全访问路由器 ZTEPlus Web 控制台及内嵌插件页，默认屏蔽远程 MCP/HA 接口。",
			Mode:                "http",
			DefaultRemotePort:   19099,
			DefaultTargetScheme: "http",
			DefaultTargetHost:   "127.0.0.1",
			DefaultTargetPort:   9099,
			DefaultSubdomain:    "panel",
			RewriteHost:         false,
			BlockMCP:            true,
			RequireGate:         true,
		},
		{
			ID:                  "stock_web",
			Name:                "中兴原厂后台",
			Description:         "自动改写 Host/Origin/Referer 适配原厂 cspd，建议平时关闭或使用限时开门。",
			Mode:                "http",
			DefaultRemotePort:   19080,
			DefaultTargetScheme: "http",
			DefaultTargetHost:   lanIPSentinel,
			DefaultTargetPort:   80,
			DefaultSubdomain:    "stock",
			RewriteHost:         true,
			RequireGate:         true,
			SuggestTTLMin:       30,
		},
		{
			ID:                "router_ssh",
			Name:              "路由器 SSH 开发",
			Description:       "纯 TCP 转发路由器 Dropbear SSH，配合 ProxyJump 远程开发调试，建议限时开启。",
			Mode:              "tcp",
			DefaultRemotePort: 19022,
			DefaultTargetHost: "127.0.0.1",
			DefaultTargetPort: 22,
			SuggestTTLMin:     120,
		},
		{
			ID:                  "home_assistant",
			Name:                "Home Assistant",
			Description:         "支持 WebSocket 长连接透传，远程控制智能家居。",
			Mode:                "http",
			DefaultRemotePort:   18123,
			DefaultTargetScheme: "http",
			DefaultTargetHost:   "",
			DefaultTargetPort:   8123,
			DefaultSubdomain:    "ha",
			RewriteHost:         false,
			RequireGate:         true,
			NeedsDevicePick:     true,
		},
		{
			ID:                  "nas",
			Name:                "NAS / 飞牛 / 群晖",
			Description:         "支持 WebSocket 与大文件流式转发，适配 fnOS(5666) / DSM(5000) / Alist(5244) 等。",
			Mode:                "http",
			DefaultRemotePort:   15666,
			DefaultTargetScheme: "http",
			DefaultTargetHost:   "",
			DefaultTargetPort:   5666,
			DefaultSubdomain:    "nas",
			RewriteHost:         false,
			InsecureSkipVerify:  true,
			RequireGate:         true,
			NeedsDevicePick:     true,
		},
		{
			ID:                  "http",
			Name:                "自定义 HTTP/HTTPS",
			Description:         "转发任意局域网 Web 管理页、PVE、Jellyfin 或本地服务。",
			Mode:                "http",
			DefaultRemotePort:   18080,
			DefaultTargetScheme: "http",
			DefaultTargetHost:   "",
			DefaultTargetPort:   8080,
			DefaultSubdomain:    "app",
			RewriteHost:         false,
			RequireGate:         true,
			NeedsDevicePick:     true,
		},
		{
			ID:                "tcp",
			Name:              "自定义 TCP (RDP/SSH/VNC)",
			Description:       "转发电脑远程桌面(3389)、内网 SSH(22)、VNC(5900) 等任意 TCP 端口。",
			Mode:              "tcp",
			DefaultRemotePort: 13389,
			DefaultTargetHost: "",
			DefaultTargetPort: 3389,
			NeedsDevicePick:   true,
			SuggestTTLMin:     60,
		},
	}
}

func defaultConfig() Config {
	return Config{
		Version: 1,
		Enabled: false,
		Server: ServerConfig{
			Port:             22,
			User:             "zte-tunnel",
			KeepaliveSec:     20,
			KeepaliveMaxMiss: 3,
		},
		Gate: GateSettings{
			Enabled:      false,
			Mode:         "totp",
			SessionHours: 24,
			TOTPIssuer:   "ZTEPlus Tunnel",
		},
		Routes: []Route{
			{
				ID:           "zteplus-panel",
				Name:         "ZTEPlus 面板",
				Preset:       "zteplus",
				Enabled:      true,
				Mode:         "http",
				RemoteBind:   "127.0.0.1",
				RemotePort:   19099,
				TargetScheme: "http",
				TargetHost:   "127.0.0.1",
				TargetPort:   9099,
				Subdomain:    "panel",
				RewriteHost:  false,
				BlockMCP:     true,
				RequireGate:  true,
			},
			{
				ID:           "stock-web",
				Name:         "中兴原厂后台",
				Preset:       "stock_web",
				Enabled:      false,
				Mode:         "http",
				RemoteBind:   "127.0.0.1",
				RemotePort:   19080,
				TargetScheme: "http",
				TargetHost:   lanIPSentinel,
				TargetPort:   80,
				Subdomain:    "stock",
				RewriteHost:  true,
				BlockMCP:     false,
				RequireGate:  true,
			},
			{
				ID:         "router-ssh",
				Name:       "路由器 SSH 开发",
				Preset:     "router_ssh",
				Enabled:    false,
				Mode:       "tcp",
				RemoteBind: "127.0.0.1",
				RemotePort: 19022,
				TargetHost: "127.0.0.1",
				TargetPort: 22,
			},
		},
		Wildcard: WildcardConfig{
			RemoteBind: defaultWildcardBind,
			RemotePort: defaultWildcardPort,
			Services:   []IngressService{},
		},
	}
}

func parseExpiresAt(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339, raw)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}
