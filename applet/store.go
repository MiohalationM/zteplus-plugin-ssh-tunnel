package applet

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

var (
	routeIDRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	sshUserRE     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	subdomainRE   = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
	domainRE      = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	hostKeyRE     = regexp.MustCompile(`^SHA256:[A-Za-z0-9+/=]{32,128}$`)
	hostKeyTypeRE = regexp.MustCompile(`^[a-z0-9._@-]{1,64}$`)
)

type freeSpaceFunc func(path string) (uint64, error)

// Store manages persisted configuration, secrets, and the SSH keypair safely.
type Store struct {
	mu        sync.RWMutex
	dataDir   string
	lanIP     string
	freeSpace freeSpaceFunc
	cfg       Config
	secrets   GateSecrets
	key       *keyPair
}

func newStore(dataDir, lanIP string, freeFn freeSpaceFunc) (*Store, error) {
	if strings.TrimSpace(dataDir) == "" {
		return nil, errors.New("data-dir is required")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("create data dir: %w", err)
	}
	if strings.TrimSpace(lanIP) == "" {
		lanIP = "192.168.5.1"
	}
	if freeFn == nil {
		freeFn = defaultFreeSpace
	}

	s := &Store{
		dataDir:   dataDir,
		lanIP:     strings.TrimSpace(lanIP),
		freeSpace: freeFn,
		cfg:       defaultConfig(),
	}

	if err := s.loadConfig(); err != nil {
		return nil, err
	}
	if err := s.loadSecrets(); err != nil {
		return nil, err
	}
	kp, err := loadOrCreateKeyPair(dataDir)
	if err != nil {
		return nil, err
	}
	s.key = kp
	return s, nil
}

func (s *Store) loadConfig() error {
	path := filepath.Join(s.dataDir, "config.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s.saveConfigCandidateLocked(s.cfg)
		}
		return fmt.Errorf("read config.json: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return fmt.Errorf("parse config.json: %w", err)
	}
	normalizeConfig(&cfg)
	if err := validateConfig(cfg); err != nil {
		return fmt.Errorf("invalid config.json: %w", err)
	}
	s.cfg = cfg
	return nil
}

func (s *Store) loadSecrets() error {
	path := filepath.Join(s.dataDir, "secrets.json")
	raw, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			key, kerr := randomHex(32)
			if kerr != nil {
				return kerr
			}
			sec := GateSecrets{CookieKeyHex: key}
			if err := s.saveSecretsCandidateLocked(sec); err != nil {
				return err
			}
			s.secrets = sec
			return nil
		}
		return fmt.Errorf("read secrets.json: %w", err)
	}
	var sec GateSecrets
	if err := json.Unmarshal(raw, &sec); err != nil {
		return fmt.Errorf("parse secrets.json: %w", err)
	}
	if len(sec.CookieKeyHex) != 64 {
		key, kerr := randomHex(32)
		if kerr != nil {
			return kerr
		}
		sec.CookieKeyHex = key
		if err := s.saveSecretsCandidateLocked(sec); err != nil {
			return err
		}
	}
	s.secrets = sec
	return nil
}

func (s *Store) checkFlashFloorLocked(writeBytes int64) error {
	if s.freeSpace == nil {
		return errors.New("无法检测存储剩余空间（已拒绝写入以保护闪存底线）")
	}
	avail, err := s.freeSpace(s.dataDir)
	if err != nil {
		return fmt.Errorf("无法检测存储剩余空间（已拒绝写入以保护闪存底线）: %w", err)
	}
	var extra uint64 = 4096
	if writeBytes > 0 {
		extra += uint64(writeBytes)
	}
	need := uint64(minFreeFlash) + extra
	if avail < need {
		return fmt.Errorf("存储剩余空间不足（当前 %d B，需至少 %d B，含 2.5 MiB 安全底线与本次写入预留）", avail, need)
	}
	return nil
}

func (s *Store) saveConfigCandidateLocked(next Config) error {
	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := s.checkFlashFloorLocked(int64(len(raw))); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.dataDir, "config.json"), raw, 0o600)
}

func (s *Store) saveSecretsCandidateLocked(next GateSecrets) error {
	raw, err := json.MarshalIndent(next, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if err := s.checkFlashFloorLocked(int64(len(raw))); err != nil {
		return err
	}
	return atomicWriteFile(filepath.Join(s.dataDir, "secrets.json"), raw, 0o600)
}

func (s *Store) Config() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg.Clone()
}

func (s *Store) Secrets() GateSecrets {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.secrets
}

func (s *Store) KeyPair() *keyPair {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.key
}

func (s *Store) LANIP() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.lanIP
}

func (s *Store) SetLANIP(ip string) {
	ip = strings.TrimSpace(ip)
	if net.ParseIP(ip) == nil {
		return
	}
	s.mu.Lock()
	s.lanIP = ip
	s.mu.Unlock()
}

func (s *Store) RotateKeyPair() (*keyPair, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkFlashFloorLocked(1024); err != nil {
		return nil, err
	}
	kp, err := generateAndSaveKeyPair(s.dataDir)
	if err != nil {
		return nil, err
	}
	s.key = kp
	return kp, nil
}

func (s *Store) UpdateServer(enabled *bool, srv ServerConfig) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.Clone()
	if enabled != nil {
		next.Enabled = *enabled
	}
	next.Server = srv
	normalizeConfig(&next)
	if err := validateConfig(next); err != nil {
		return Config{}, err
	}
	if next.Enabled {
		if strings.TrimSpace(next.Server.Host) == "" {
			return Config{}, errors.New("请先填写 VPS 服务器地址后再启用隧道")
		}
		if strings.TrimSpace(next.Server.HostKeySHA256) == "" {
			return Config{}, errors.New("启用前必须先点击「探测指纹」锁定服务器 SSH 指纹，防止中间人攻击")
		}
	}
	if err := s.saveConfigCandidateLocked(next); err != nil {
		return Config{}, err
	}
	s.cfg = next
	return s.cfg.Clone(), nil
}

func (s *Store) UpsertRoute(r Route, isNew bool) (Config, Route, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.Clone()
	normalizeRoute(&r)
	if isNew && r.ID == "" {
		r.ID = generateRouteID(r.Name, r.Preset, next.Routes)
	}
	if err := validateRoute(r); err != nil {
		return Config{}, Route{}, err
	}

	idx := -1
	for i := range next.Routes {
		if next.Routes[i].ID == r.ID {
			idx = i
			break
		}
	}
	if isNew {
		if idx >= 0 {
			return Config{}, Route{}, fmt.Errorf("规则 ID %q 已存在", r.ID)
		}
		if len(next.Routes) >= maxRoutes {
			return Config{}, Route{}, fmt.Errorf("最多支持 %d 条转发规则", maxRoutes)
		}
		next.Routes = append(next.Routes, r)
	} else {
		if idx < 0 {
			return Config{}, Route{}, fmt.Errorf("未找到规则 %q", r.ID)
		}
		next.Routes[idx] = r
	}

	if err := validateConfig(next); err != nil {
		return Config{}, Route{}, err
	}
	if err := s.saveConfigCandidateLocked(next); err != nil {
		return Config{}, Route{}, err
	}
	s.cfg = next
	return s.cfg.Clone(), r, nil
}

func (s *Store) DeleteRoute(id string) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.Clone()
	idx := -1
	for i := range next.Routes {
		if next.Routes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Config{}, fmt.Errorf("未找到规则 %q", id)
	}
	next.Routes = append(next.Routes[:idx], next.Routes[idx+1:]...)
	if err := s.saveConfigCandidateLocked(next); err != nil {
		return Config{}, err
	}
	s.cfg = next
	return s.cfg.Clone(), nil
}

func (s *Store) ToggleRoute(id string, enabled bool, ttlMinutes int, now time.Time) (Config, Route, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.Clone()
	idx := -1
	for i := range next.Routes {
		if next.Routes[i].ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return Config{}, Route{}, fmt.Errorf("未找到规则 %q", id)
	}
	if ttlMinutes < 0 || ttlMinutes > 10080 {
		return Config{}, Route{}, errors.New("限时时长范围应为 0–10080 分钟")
	}
	next.Routes[idx].Enabled = enabled
	if enabled && ttlMinutes > 0 {
		next.Routes[idx].ExpiresAt = now.UTC().Add(time.Duration(ttlMinutes) * time.Minute).Format(time.RFC3339)
	} else {
		next.Routes[idx].ExpiresAt = ""
	}
	if err := validateConfig(next); err != nil {
		return Config{}, Route{}, err
	}
	if err := s.saveConfigCandidateLocked(next); err != nil {
		return Config{}, Route{}, err
	}
	s.cfg = next
	return s.cfg.Clone(), next.Routes[idx], nil
}

// ExpireRoutes disables any route whose ExpiresAt has passed and returns their names.
func (s *Store) ExpireRoutes(now time.Time) (Config, []Route, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var expired []Route
	next := s.cfg.Clone()
	changed := false
	for i := range next.Routes {
		r := &next.Routes[i]
		if !r.Enabled || r.ExpiresAt == "" {
			continue
		}
		exp, ok := parseExpiresAt(r.ExpiresAt)
		if ok && !exp.After(now) {
			r.Enabled = false
			r.ExpiresAt = ""
			expired = append(expired, *r)
			changed = true
		}
	}
	if !changed {
		return s.cfg.Clone(), nil, nil
	}
	if err := s.saveConfigCandidateLocked(next); err != nil {
		return Config{}, nil, err
	}
	s.cfg = next
	return s.cfg.Clone(), expired, nil
}

func (s *Store) UpdateGate(settings GateSettings, newPassword string) (Config, GateSecrets, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	nextCfg := s.cfg.Clone()
	nextSec := s.secrets

	normalizeGate(&settings)
	if err := validateGate(settings); err != nil {
		return Config{}, GateSecrets{}, err
	}
	if newPassword != "" {
		if len(newPassword) < 8 || len(newPassword) > 128 {
			return Config{}, GateSecrets{}, errors.New("门禁密码长度需为 8–128 位")
		}
		hash, err := hashGatePassword(newPassword)
		if err != nil {
			return Config{}, GateSecrets{}, err
		}
		nextSec.PasswordHash = hash
	}
	if settings.Enabled {
		if (settings.Mode == "totp" || settings.Mode == "both") && nextSec.TOTPSecret == "" {
			sec, err := generateTOTPSecret()
			if err != nil {
				return Config{}, GateSecrets{}, err
			}
			nextSec.TOTPSecret = sec
		}
		if (settings.Mode == "password" || settings.Mode == "both") && nextSec.PasswordHash == "" {
			return Config{}, GateSecrets{}, errors.New("当前门禁模式要求先设置独立密码")
		}
	}

	nextCfg.Gate = settings
	if err := validateConfig(nextCfg); err != nil {
		return Config{}, GateSecrets{}, err
	}
	if err := s.saveSecretsCandidateLocked(nextSec); err != nil {
		return Config{}, GateSecrets{}, err
	}
	if err := s.saveConfigCandidateLocked(nextCfg); err != nil {
		return Config{}, GateSecrets{}, err
	}
	s.cfg = nextCfg
	s.secrets = nextSec
	return s.cfg.Clone(), s.secrets, nil
}

func (s *Store) ResetTOTPSecret() (string, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sec, err := generateTOTPSecret()
	if err != nil {
		return "", "", err
	}
	cookieKey, err := randomHex(32)
	if err != nil {
		return "", "", err
	}
	nextSec := s.secrets
	nextSec.TOTPSecret = sec
	nextSec.CookieKeyHex = cookieKey
	if err := s.saveSecretsCandidateLocked(nextSec); err != nil {
		return "", "", err
	}
	s.secrets = nextSec
	uri := buildTOTPURI(s.cfg.Gate.TOTPIssuer, "admin", sec)
	return sec, uri, nil
}

func (s *Store) RevokeGateSessions() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	cookieKey, err := randomHex(32)
	if err != nil {
		return err
	}
	nextSec := s.secrets
	nextSec.CookieKeyHex = cookieKey
	if err := s.saveSecretsCandidateLocked(nextSec); err != nil {
		return err
	}
	s.secrets = nextSec
	return nil
}

func (s *Store) UpdateWildcard(wc WildcardConfig) (Config, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.cfg.Clone()
	next.Wildcard = wc.Clone()
	normalizeConfig(&next)
	if err := validateConfig(next); err != nil {
		return Config{}, err
	}
	// Persist candidate config atomically before mutating in-memory state.
	if err := s.saveConfigCandidateLocked(next); err != nil {
		return Config{}, err
	}
	s.cfg = next
	return s.cfg.Clone(), nil
}

func normalizeConfig(cfg *Config) {
	if cfg.Version <= 0 {
		cfg.Version = 1
	}
	cfg.Server.Host = strings.TrimSpace(cfg.Server.Host)
	cfg.Server.User = strings.TrimSpace(cfg.Server.User)
	cfg.Server.HostKeySHA256 = strings.TrimSpace(cfg.Server.HostKeySHA256)
	cfg.Server.HostKeyType = strings.TrimSpace(cfg.Server.HostKeyType)
	cfg.Server.PublicDomain = strings.ToLower(strings.Trim(strings.TrimSpace(cfg.Server.PublicDomain), "."))
	if cfg.Server.Port == 0 {
		cfg.Server.Port = 22
	}
	if cfg.Server.User == "" {
		cfg.Server.User = "zte-tunnel"
	}
	if cfg.Server.KeepaliveSec == 0 {
		cfg.Server.KeepaliveSec = 20
	}
	if cfg.Server.KeepaliveMaxMiss == 0 {
		cfg.Server.KeepaliveMaxMiss = 3
	}
	normalizeGate(&cfg.Gate)
	for i := range cfg.Routes {
		normalizeRoute(&cfg.Routes[i])
	}
	normalizeWildcard(&cfg.Wildcard)
}

func normalizeWildcard(wc *WildcardConfig) {
	dom := strings.ToLower(strings.TrimSpace(wc.BaseDomain))
	dom = strings.TrimPrefix(dom, "*.")
	dom = strings.Trim(dom, ".")
	wc.BaseDomain = dom
	wc.RemoteBind = strings.TrimSpace(wc.RemoteBind)
	if wc.RemoteBind == "" {
		wc.RemoteBind = defaultWildcardBind
	}
	if wc.RemotePort == 0 {
		wc.RemotePort = defaultWildcardPort
	}
	if wc.Services == nil {
		wc.Services = []IngressService{}
	}
	usedIDs := make([]Route, 0, len(wc.Services))
	for i := range wc.Services {
		svc := &wc.Services[i]
		svc.ID = strings.ToLower(strings.TrimSpace(svc.ID))
		svc.Name = strings.TrimSpace(svc.Name)
		svc.PluginID = strings.ToLower(strings.TrimSpace(svc.PluginID))
		svc.Subdomain = strings.ToLower(strings.TrimSpace(svc.Subdomain))
		svc.TargetScheme = strings.ToLower(strings.TrimSpace(svc.TargetScheme))
		if svc.TargetScheme == "" {
			svc.TargetScheme = "http"
		}
		svc.TargetHost = strings.TrimSpace(svc.TargetHost)
		if svc.PluginID != "" && svc.TargetHost == "" {
			svc.TargetHost = "127.0.0.1"
		}
		if svc.ID == "" {
			seed := svc.Subdomain
			if seed == "" {
				seed = svc.PluginID
			}
			svc.ID = generateRouteID(svc.Name, seed, usedIDs)
		}
		usedIDs = append(usedIDs, Route{ID: svc.ID})
	}
}

func normalizeGate(g *GateSettings) {
	g.Mode = strings.ToLower(strings.TrimSpace(g.Mode))
	if g.Mode == "" {
		g.Mode = "totp"
	}
	if g.SessionHours == 0 {
		g.SessionHours = 24
	}
	g.TOTPIssuer = strings.TrimSpace(g.TOTPIssuer)
	if g.TOTPIssuer == "" {
		g.TOTPIssuer = "ZTEPlus Tunnel"
	}
}

func normalizeRoute(r *Route) {
	r.ID = strings.ToLower(strings.TrimSpace(r.ID))
	r.Name = strings.TrimSpace(r.Name)
	r.Preset = strings.ToLower(strings.TrimSpace(r.Preset))
	r.Mode = strings.ToLower(strings.TrimSpace(r.Mode))
	if r.Mode == "" {
		r.Mode = "http"
	}
	r.RemoteBind = strings.TrimSpace(r.RemoteBind)
	if r.RemoteBind == "" {
		r.RemoteBind = "127.0.0.1"
	}
	r.TargetScheme = strings.ToLower(strings.TrimSpace(r.TargetScheme))
	if r.Mode == "http" && r.TargetScheme == "" {
		r.TargetScheme = "http"
	}
	if r.Mode == "tcp" {
		r.TargetScheme = ""
		r.RewriteHost = false
		r.BlockMCP = false
		r.RequireGate = false
	}
	r.TargetHost = strings.TrimSpace(r.TargetHost)
	r.Subdomain = strings.ToLower(strings.TrimSpace(r.Subdomain))
	r.ExpiresAt = strings.TrimSpace(r.ExpiresAt)
}

func validateConfig(cfg Config) error {
	if cfg.Server.Host != "" {
		if err := validateHostInput(cfg.Server.Host); err != nil {
			return fmt.Errorf("VPS 地址无效: %w", err)
		}
	}
	if cfg.Server.Port < 1 || cfg.Server.Port > 65535 {
		return errors.New("SSH 端口必须在 1–65535 之间")
	}
	if !sshUserRE.MatchString(cfg.Server.User) {
		return errors.New("SSH 用户名仅允许字母、数字、点、下划线和短横线")
	}
	if cfg.Server.HostKeySHA256 != "" && !hostKeyRE.MatchString(cfg.Server.HostKeySHA256) {
		return errors.New("SSH HostKey 指纹格式必须为 SHA256:...")
	}
	if cfg.Server.HostKeyType != "" && !hostKeyTypeRE.MatchString(cfg.Server.HostKeyType) {
		return errors.New("SSH HostKey 算法名称格式无效")
	}
	if cfg.Server.KeepaliveSec < 10 || cfg.Server.KeepaliveSec > 120 {
		return errors.New("心跳间隔必须在 10–120 秒之间")
	}
	if cfg.Server.KeepaliveMaxMiss < 2 || cfg.Server.KeepaliveMaxMiss > 10 {
		return errors.New("心跳最大超时次数必须在 2–10 之间")
	}
	if cfg.Server.PublicDomain != "" && !domainRE.MatchString(cfg.Server.PublicDomain) {
		return errors.New("主域名格式无效（例如 example.com）")
	}
	if err := validateGate(cfg.Gate); err != nil {
		return err
	}
	if len(cfg.Routes) > maxRoutes {
		return fmt.Errorf("最多支持 %d 条转发规则", maxRoutes)
	}
	seenIDs := make(map[string]struct{}, len(cfg.Routes))
	seenRemote := make(map[string]string, len(cfg.Routes))
	for _, r := range cfg.Routes {
		if err := validateRoute(r); err != nil {
			return err
		}
		if _, dup := seenIDs[r.ID]; dup {
			return fmt.Errorf("存在重复的规则 ID: %s", r.ID)
		}
		seenIDs[r.ID] = struct{}{}
		key := fmt.Sprintf("%s:%d", r.RemoteBind, r.RemotePort)
		if prev, dup := seenRemote[key]; dup {
			return fmt.Errorf("远端端口 %s 与规则 %q 冲突", key, prev)
		}
		seenRemote[key] = r.Name
	}
	if err := validateWildcard(cfg.Wildcard, seenRemote, cfg.Gate.Enabled); err != nil {
		return err
	}
	return nil
}

func validateWildcard(wc WildcardConfig, routeRemote map[string]string, gateEnabled bool) error {
	if wc.RemoteBind != "127.0.0.1" && wc.RemoteBind != "::1" {
		return errors.New("泛域名单端口监听仅支持 127.0.0.1 或 ::1（需置于反代或 Cloudflare Tunnel 之后）")
	}
	if wc.RemotePort < 1024 || wc.RemotePort > 65535 {
		return errors.New("泛域名远端端口必须在 1024–65535 之间")
	}
	if wc.Enabled && wc.BaseDomain == "" {
		return errors.New("启用泛域名入口前请填写基础域名（例如 home.example.com）")
	}
	if wc.BaseDomain != "" {
		if net.ParseIP(wc.BaseDomain) != nil || !domainRE.MatchString(wc.BaseDomain) || !strings.Contains(wc.BaseDomain, ".") {
			return errors.New("泛域名基础域名格式无效（例如 home.example.com，不可为 IP）")
		}
		for _, lbl := range strings.Split(wc.BaseDomain, ".") {
			if !subdomainRE.MatchString(lbl) {
				return errors.New("泛域名基础域名包含无效标签")
			}
		}
	}
	if wc.Enabled {
		key := fmt.Sprintf("%s:%d", wc.RemoteBind, wc.RemotePort)
		if prev, dup := routeRemote[key]; dup {
			return fmt.Errorf("泛域名远端端口 %s 与规则 %q 冲突", key, prev)
		}
	}
	if len(wc.Services) > maxIngressServices {
		return fmt.Errorf("泛域名入口最多支持 %d 个服务", maxIngressServices)
	}
	seenIDs := make(map[string]struct{}, len(wc.Services))
	seenSubs := make(map[string]string, len(wc.Services))
	for _, svc := range wc.Services {
		if !routeIDRE.MatchString(svc.ID) {
			return fmt.Errorf("泛域名服务 ID %q 无效（仅支持小写字母、数字和短横线）", svc.ID)
		}
		if _, dup := seenIDs[svc.ID]; dup {
			return fmt.Errorf("泛域名服务 ID 重复: %s", svc.ID)
		}
		seenIDs[svc.ID] = struct{}{}
		if svc.Name == "" || len(svc.Name) > 64 || strings.ContainsAny(svc.Name, "\r\n") {
			return errors.New("泛域名服务名称不能为空且不超过 64 字符")
		}
		if !subdomainRE.MatchString(svc.Subdomain) {
			return fmt.Errorf("子域名前缀 %q 无效（仅支持单个小写标签，例如 panel、nas）", svc.Subdomain)
		}
		if prev, dup := seenSubs[svc.Subdomain]; dup {
			return fmt.Errorf("子域名 %q 与服务 %q 冲突", svc.Subdomain, prev)
		}
		seenSubs[svc.Subdomain] = svc.Name
		if svc.TargetScheme != "http" && svc.TargetScheme != "https" {
			return errors.New("泛域名服务协议仅支持 http 或 https")
		}
		if svc.TargetHost != lanIPSentinel {
			if err := validateHostInput(svc.TargetHost); err != nil {
				return fmt.Errorf("泛域名服务 %q 目标地址无效: %w", svc.Name, err)
			}
		}
		if svc.PluginID != "" {
			if svc.TargetPort < 0 || svc.TargetPort > 65535 {
				return fmt.Errorf("泛域名服务 %q 目标端口必须在 0–65535 之间", svc.Name)
			}
		} else if svc.TargetPort < 1 || svc.TargetPort > 65535 {
			return fmt.Errorf("泛域名服务 %q 目标端口必须在 1–65535 之间", svc.Name)
		}
		// B1 fail-closed: enabled wildcard services for discovered plugins or requiring Gate
		// cannot be saved exposed when neither built-in Gate nor explicit external auth is active.
		if wc.Enabled && svc.Enabled && (svc.RequireGate || svc.PluginID != "") && !gateEnabled && !wc.ExternalAuthConfirmed {
			return fmt.Errorf("泛域名服务 %q 需开启内建 2FA 门禁，或在泛域名入口勾选确认已配置外部认证网关（如 Cloudflare Access）", svc.Name)
		}
	}
	return nil
}

func validateGate(g GateSettings) error {
	switch g.Mode {
	case "totp", "password", "both":
	default:
		return errors.New("门禁模式必须为 totp、password 或 both")
	}
	if g.SessionHours < 1 || g.SessionHours > 168 {
		return errors.New("门禁会话有效期必须在 1–168 小时之间")
	}
	if len(g.TOTPIssuer) > 48 || strings.ContainsAny(g.TOTPIssuer, "\r\n:/") {
		return errors.New("TOTP 签发者名称不能超过 48 字符且不可含特殊符号")
	}
	return nil
}

func validateRoute(r Route) error {
	if !routeIDRE.MatchString(r.ID) {
		return errors.New("规则 ID 仅支持小写字母、数字和短横线（1–32 字符）")
	}
	if r.Name == "" || len(r.Name) > 64 || strings.ContainsAny(r.Name, "\r\n") {
		return errors.New("规则名称不能为空且不超过 64 字符")
	}
	if r.Mode != "http" && r.Mode != "tcp" {
		return errors.New("转发模式仅支持 http 或 tcp")
	}
	if r.RemotePort < 1024 || r.RemotePort > 65535 {
		return errors.New("远端端口必须在 1024–65535 之间（避免占用系统特权端口）")
	}
	switch r.RemoteBind {
	case "127.0.0.1", "::1":
	case "0.0.0.0":
		if !r.AllowPublicBind {
			return errors.New("为保障安全，远端监听默认仅允许 127.0.0.1；若确需公网直连请明确勾选风险确认")
		}
	default:
		return errors.New("远端监听地址仅支持 127.0.0.1、::1 或（明确确认后）0.0.0.0")
	}
	if r.Mode == "http" && r.TargetScheme != "http" && r.TargetScheme != "https" {
		return errors.New("HTTP 规则协议仅支持 http 或 https")
	}
	if r.TargetHost != lanIPSentinel {
		if err := validateHostInput(r.TargetHost); err != nil {
			return fmt.Errorf("内网目标地址无效: %w", err)
		}
	}
	if r.TargetPort < 1 || r.TargetPort > 65535 {
		return errors.New("内网目标端口必须在 1–65535 之间")
	}
	if r.Subdomain != "" && !subdomainRE.MatchString(r.Subdomain) {
		return errors.New("子域名前缀仅允许小写字母、数字和短横线（例如 panel、nas）")
	}
	if r.ExpiresAt != "" {
		if _, ok := parseExpiresAt(r.ExpiresAt); !ok {
			return errors.New("过期时间格式必须为 RFC3339")
		}
	}
	return nil
}

func validateHostInput(host string) error {
	host = strings.TrimSpace(host)
	if host == "" || len(host) > 253 {
		return errors.New("地址不能为空")
	}
	if strings.ContainsAny(host, " \t\r\n/\\:@\"'`;$()|&<>") {
		return errors.New("包含非法字符")
	}
	if net.ParseIP(host) != nil {
		return nil
	}
	if domainRE.MatchString(host) {
		return nil
	}
	return errors.New("请填写有效的 IP 地址或域名")
}

func generateRouteID(name, preset string, existing []Route) string {
	base := strings.ToLower(strings.TrimSpace(preset))
	if base == "" {
		var b strings.Builder
		for _, ch := range strings.ToLower(name) {
			if (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
				b.WriteRune(ch)
			} else if ch == '-' || ch == '_' || ch == ' ' {
				if b.Len() > 0 && b.String()[b.Len()-1] != '-' {
					b.WriteByte('-')
				}
			}
		}
		base = strings.Trim(b.String(), "-")
	}
	if base == "" || !routeIDRE.MatchString(base) {
		base = "route"
	}
	if len(base) > 24 {
		base = strings.TrimRight(base[:24], "-")
	}
	used := make(map[string]struct{}, len(existing))
	for _, r := range existing {
		used[r.ID] = struct{}{}
	}
	if _, ok := used[base]; !ok {
		return base
	}
	for i := 2; i < 100; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		if _, ok := used[cand]; !ok {
			return cand
		}
	}
	suffix, _ := randomHex(3)
	return "route-" + suffix
}

func randomHex(nBytes int) (string, error) {
	buf := make([]byte, nBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func atomicWriteFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return err
	}
	cleanup = false
	return nil
}
