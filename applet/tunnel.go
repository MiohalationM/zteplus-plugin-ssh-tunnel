package applet

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type activeRouteHandle struct {
	route  Route
	cancel context.CancelFunc
	ln     net.Listener
	srv    *http.Server
}

type routeRuntimeState struct {
	counters  *routeCounters
	listening bool
	lastError string
}

// TunnelManager supervises a single resilient SSH client connection and all active
// reverse-forwarded HTTP/TCP routes on top of it.
type TunnelManager struct {
	store    *Store
	gate     *GateManager
	notifier *hostNotifier
	onChange func()
	now      func() time.Time

	wakeCh      chan struct{}
	reconnectCh chan struct{}
	reconcileCh chan struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu             sync.Mutex
	state          string
	connected      bool
	connectedAt    time.Time
	latencyMs      int64
	reconnectCount int64
	lastErr        string
	client         *ssh.Client
	active         map[string]*activeRouteHandle
	stats          map[string]*routeRuntimeState
	wasConnected   bool
}

func newTunnelManager(store *Store, gate *GateManager, notifier *hostNotifier, onChange func()) *TunnelManager {
	return &TunnelManager{
		store:       store,
		gate:        gate,
		notifier:    notifier,
		onChange:    onChange,
		now:         time.Now,
		wakeCh:      make(chan struct{}, 1),
		reconnectCh: make(chan struct{}, 1),
		reconcileCh: make(chan struct{}, 1),
		state:       "disabled",
		active:      make(map[string]*activeRouteHandle),
		stats:       make(map[string]*routeRuntimeState),
	}
}

func (m *TunnelManager) Start(parent context.Context) {
	ctx, cancel := context.WithCancel(parent)
	m.cancel = cancel
	m.wg.Add(2)
	go m.superviseLoop(ctx)
	go m.ttlLoop(ctx)
}

func (m *TunnelManager) Stop() {
	if m.cancel != nil {
		m.cancel()
	}
	m.closeCurrentClient()
	m.wg.Wait()
}

// TriggerReconnect drops any existing SSH connection and reconnects immediately.
func (m *TunnelManager) TriggerReconnect() {
	m.closeCurrentClient()
	select {
	case m.reconnectCh <- struct{}{}:
	default:
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

// TriggerReconcile applies route additions/edits/toggles without dropping the SSH session.
func (m *TunnelManager) TriggerReconcile() {
	select {
	case m.reconcileCh <- struct{}{}:
	default:
	}
	select {
	case m.wakeCh <- struct{}{}:
	default:
	}
}

func (m *TunnelManager) notifyChange() {
	if m.onChange != nil {
		m.onChange()
	}
}

func (m *TunnelManager) routeStateLocked(id string) *routeRuntimeState {
	st, ok := m.stats[id]
	if !ok {
		st = &routeRuntimeState{counters: &routeCounters{}}
		m.stats[id] = st
	}
	return st
}

func (m *TunnelManager) ttlLoop(ctx context.Context) {
	defer m.wg.Done()
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_, expired, err := m.store.ExpireRoutes(m.now())
			if err != nil {
				log.Printf("ssh-tunnel: expire routes: %v", err)
				continue
			}
			if len(expired) > 0 {
				m.TriggerReconcile()
				names := make([]string, 0, len(expired))
				for _, r := range expired {
					names = append(names, r.Name)
				}
				log.Printf("ssh-tunnel: auto-closed expired TTL routes: %s", strings.Join(names, ", "))
				m.sendNotify(ctx, "临时穿透已自动关闭", "以下限时规则已到期并自动关闭："+strings.Join(names, "、"), "info", "ttl_closed")
				m.notifyChange()
			}
		}
	}
}

func (m *TunnelManager) superviseLoop(ctx context.Context) {
	defer m.wg.Done()
	backoff := 2 * time.Second
	const maxBackoff = 60 * time.Second

	for {
		if ctx.Err() != nil {
			m.closeCurrentClient()
			return
		}

		cfg := m.store.Config()
		if !cfg.Enabled {
			m.closeCurrentClient()
			m.setState("disabled", false, "", 0)
			backoff = 2 * time.Second
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
				continue
			case <-m.reconnectCh:
				continue
			}
		}
		if strings.TrimSpace(cfg.Server.Host) == "" || strings.TrimSpace(cfg.Server.HostKeySHA256) == "" {
			m.closeCurrentClient()
			m.setState("unconfigured", false, "尚未完成 VPS 地址与 SSH 指纹配置", 0)
			select {
			case <-ctx.Done():
				return
			case <-m.wakeCh:
				continue
			case <-m.reconnectCh:
				continue
			}
		}

		kp := m.store.KeyPair()
		if kp == nil || kp.Signer == nil {
			m.setState("error", false, "本地 SSH 私钥不可用", 0)
			if !waitOrWake(ctx, 10*time.Second, m.wakeCh, m.reconnectCh) {
				return
			}
			continue
		}

		m.setState("connecting", false, "", 0)
		client, rttMs, err := m.dialSSH(ctx, cfg.Server, kp.Signer)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			m.mu.Lock()
			wasUp := m.wasConnected
			m.wasConnected = false
			m.reconnectCount++
			m.mu.Unlock()
			m.setState("reconnecting", false, err.Error(), 0)
			if wasUp {
				m.sendNotify(ctx, "SSH 穿透已断开", fmt.Sprintf("与 %s 的隧道连接中断：%v，正在自动重连。", cfg.Server.Host, err), "warn", "tunnel_down")
			}
			log.Printf("ssh-tunnel: connect %s:%d failed: %v (retry in %s)", cfg.Server.Host, cfg.Server.Port, err, backoff)
			if !waitOrWake(ctx, backoff, m.reconnectCh, m.wakeCh) {
				return
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}

		backoff = 2 * time.Second
		m.mu.Lock()
		recovered := m.reconnectCount > 0 && !m.wasConnected
		m.client = client
		m.connected = true
		m.wasConnected = true
		m.state = "connected"
		m.connectedAt = m.now()
		m.latencyMs = rttMs
		m.lastErr = ""
		m.mu.Unlock()
		log.Printf("ssh-tunnel: connected to %s:%d (rtt=%dms)", cfg.Server.Host, cfg.Server.Port, rttMs)
		if recovered {
			m.sendNotify(ctx, "SSH 穿透已恢复", fmt.Sprintf("已重新连接到 %s（延迟 %dms）。", cfg.Server.Host, rttMs), "info", "tunnel_up")
		}

		m.reconcileRoutes(ctx, client)
		m.notifyChange()

		discErr := m.runSession(ctx, client, cfg.Server)
		m.closeCurrentClient()
		if ctx.Err() != nil {
			return
		}
		if !m.store.Config().Enabled {
			continue
		}
		if discErr != nil {
			log.Printf("ssh-tunnel: session ended: %v", discErr)
			m.mu.Lock()
			wasUp := m.wasConnected
			m.wasConnected = false
			m.reconnectCount++
			m.mu.Unlock()
			m.setState("reconnecting", false, discErr.Error(), 0)
			if wasUp {
				m.sendNotify(ctx, "SSH 穿透断开重连中", fmt.Sprintf("隧道已断开（%v），正在自动重建连接。", discErr), "warn", "tunnel_down")
			}
		}
		if !waitOrWake(ctx, 2*time.Second, m.reconnectCh, m.wakeCh) {
			return
		}
	}
}

func (m *TunnelManager) dialSSH(ctx context.Context, srv ServerConfig, signer ssh.Signer) (*ssh.Client, int64, error) {
	dialCtx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()

	addr := net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port))
	start := time.Now()
	rawConn, err := dialTCPWithLoopbackDNSFallback(dialCtx, addr)
	if err != nil {
		return nil, 0, fmt.Errorf("TCP 连接失败: %w", err)
	}
	if tcp, ok := rawConn.(*net.TCPConn); ok {
		_ = tcp.SetKeepAlive(true)
		_ = tcp.SetKeepAlivePeriod(30 * time.Second)
	}
	if dl, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	wantFP := strings.TrimSpace(srv.HostKeySHA256)
	sshCfg := &ssh.ClientConfig{
		User: srv.User,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			got := ssh.FingerprintSHA256(key)
			if subtle.ConstantTimeCompare([]byte(got), []byte(wantFP)) != 1 {
				return fmt.Errorf("服务器 SSH 指纹不匹配（期望 %s，实际 %s），已拒绝连接", wantFP, got)
			}
			return nil
		},
		Timeout: 12 * time.Second,
	}

	conn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, 0, fmt.Errorf("SSH 认证或握手失败: %w", err)
	}
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(conn, chans, reqs), time.Since(start).Milliseconds(), nil
}

func (m *TunnelManager) runSession(ctx context.Context, client *ssh.Client, srv ServerConfig) error {
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- client.Wait()
	}()

	interval := time.Duration(srv.KeepaliveSec) * time.Second
	if interval < 10*time.Second {
		interval = 20 * time.Second
	}
	maxMiss := srv.KeepaliveMaxMiss
	if maxMiss < 2 {
		maxMiss = 3
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	misses := 0
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case err := <-waitCh:
			if err == nil {
				return errors.New("服务器关闭了 SSH 连接")
			}
			return err
		case <-m.reconnectCh:
			return errors.New("手动触发重连")
		case <-m.reconcileCh:
			cur := m.store.Config()
			if !cur.Enabled || serverConfigChanged(srv, cur.Server) {
				return errors.New("配置已变更，正在应用新连接")
			}
			m.reconcileRoutes(ctx, client)
			m.notifyChange()
		case <-m.wakeCh:
			cur := m.store.Config()
			if !cur.Enabled || serverConfigChanged(srv, cur.Server) {
				return errors.New("服务器配置已更新")
			}
			m.reconcileRoutes(ctx, client)
			m.notifyChange()
		case <-ticker.C:
			probeStart := time.Now()
			errCh := make(chan error, 1)
			go func() {
				_, _, err := client.SendRequest("keepalive@openssh.com", true, nil)
				errCh <- err
			}()
			probeTimeout := min(interval/2, 8*time.Second)
			if probeTimeout < 3*time.Second {
				probeTimeout = 3 * time.Second
			}
			select {
			case err := <-errCh:
				if err != nil {
					misses++
					if misses >= maxMiss {
						return fmt.Errorf("SSH 心跳连续失败 %d 次: %w", misses, err)
					}
				} else {
					misses = 0
					m.mu.Lock()
					m.latencyMs = time.Since(probeStart).Milliseconds()
					m.mu.Unlock()
				}
			case <-time.After(probeTimeout):
				misses++
				if misses >= maxMiss {
					return fmt.Errorf("SSH 心跳连续超时 %d 次", misses)
				}
			case err := <-waitCh:
				if err == nil {
					return errors.New("服务器关闭了 SSH 连接")
				}
				return err
			case <-ctx.Done():
				return ctx.Err()
			}
		}
	}
}

func serverConfigChanged(a, b ServerConfig) bool {
	return a.Host != b.Host ||
		a.Port != b.Port ||
		a.User != b.User ||
		a.HostKeySHA256 != b.HostKeySHA256 ||
		a.KeepaliveSec != b.KeepaliveSec ||
		a.KeepaliveMaxMiss != b.KeepaliveMaxMiss
}

func routeSpecEqual(a, b Route) bool {
	return a.Enabled == b.Enabled &&
		a.Mode == b.Mode &&
		a.RemoteBind == b.RemoteBind &&
		a.RemotePort == b.RemotePort &&
		a.TargetScheme == b.TargetScheme &&
		a.TargetHost == b.TargetHost &&
		a.TargetPort == b.TargetPort &&
		a.RewriteHost == b.RewriteHost &&
		a.BlockMCP == b.BlockMCP &&
		a.InsecureSkipVerify == b.InsecureSkipVerify &&
		a.RequireGate == b.RequireGate &&
		a.Name == b.Name
}

func (m *TunnelManager) reconcileRoutes(ctx context.Context, client *ssh.Client) {
	cfg := m.store.Config()
	desired := make(map[string]Route, len(cfg.Routes))
	for _, r := range cfg.Routes {
		if r.Enabled {
			desired[r.ID] = r
		}
	}

	// 1. Identify handles to stop (deleted, disabled, or changed).
	var toStop []*activeRouteHandle
	m.mu.Lock()
	for id, h := range m.active {
		want, ok := desired[id]
		if !ok || !routeSpecEqual(h.route, want) {
			toStop = append(toStop, h)
			delete(m.active, id)
			st := m.routeStateLocked(id)
			st.listening = false
			st.lastError = ""
		}
	}
	// Clear errors on disabled routes.
	for _, r := range cfg.Routes {
		if !r.Enabled {
			st := m.routeStateLocked(r.ID)
			st.listening = false
			st.lastError = ""
		}
	}
	// Clean stale stats for deleted routes.
	allIDs := make(map[string]struct{}, len(cfg.Routes))
	for _, r := range cfg.Routes {
		allIDs[r.ID] = struct{}{}
	}
	for id := range m.stats {
		if _, ok := allIDs[id]; !ok {
			delete(m.stats, id)
		}
	}
	m.mu.Unlock()

	for _, h := range toStop {
		stopRouteHandle(h)
	}

	// 2. Start newly enabled or updated routes.
	for _, r := range cfg.Routes {
		if !r.Enabled {
			continue
		}
		m.mu.Lock()
		_, already := m.active[r.ID]
		st := m.routeStateLocked(r.ID)
		counters := st.counters
		m.mu.Unlock()
		if already {
			continue
		}

		remoteAddr := net.JoinHostPort(r.RemoteBind, strconv.Itoa(r.RemotePort))
		ln, err := client.Listen("tcp", remoteAddr)
		if err != nil {
			log.Printf("ssh-tunnel: remote listen %s (%s) failed: %v", remoteAddr, r.ID, err)
			m.mu.Lock()
			st := m.routeStateLocked(r.ID)
			st.listening = false
			st.lastError = fmt.Sprintf("远端监听 %s 失败: %v（请检查 VPS authorized_keys permitlisten 与端口占用）", remoteAddr, err)
			m.mu.Unlock()
			continue
		}

		rCtx, rCancel := context.WithCancel(ctx)
		handle := &activeRouteHandle{
			route:  r,
			cancel: rCancel,
			ln:     ln,
		}
		if r.Mode == "http" {
			handler := buildRouteHTTPHandler(r, m.store, m.gate, counters)
			srv := &http.Server{
				Handler:           handler,
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       120 * time.Second,
			}
			handle.srv = srv
			trackedLn := &countingListener{Listener: ln, active: &counters.activeConns}
			go func(routeID string) {
				if err := srv.Serve(trackedLn); err != nil && !errors.Is(err, http.ErrServerClosed) && rCtx.Err() == nil {
					log.Printf("ssh-tunnel: http route %s stopped: %v", routeID, err)
				}
			}(r.ID)
		} else {
			go serveTCPForward(rCtx, ln, r, m.store, counters)
		}

		m.mu.Lock()
		m.active[r.ID] = handle
		st = m.routeStateLocked(r.ID)
		st.listening = true
		st.lastError = ""
		m.mu.Unlock()
		log.Printf("ssh-tunnel: route %q (%s) forwarding remote %s -> %s:%d",
			r.ID, r.Mode, remoteAddr, resolveRouteTargetHost(r, m.store.LANIP()), r.TargetPort)
	}
}

func stopRouteHandle(h *activeRouteHandle) {
	if h == nil {
		return
	}
	if h.cancel != nil {
		h.cancel()
	}
	if h.srv != nil {
		shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = h.srv.Shutdown(shutCtx)
		cancel()
	}
	if h.ln != nil {
		_ = h.ln.Close()
	}
}

func (m *TunnelManager) closeCurrentClient() {
	m.mu.Lock()
	client := m.client
	m.client = nil
	m.connected = false
	m.connectedAt = time.Time{}
	m.latencyMs = 0
	handles := make([]*activeRouteHandle, 0, len(m.active))
	for id, h := range m.active {
		handles = append(handles, h)
		delete(m.active, id)
	}
	for _, st := range m.stats {
		st.listening = false
	}
	m.mu.Unlock()

	for _, h := range handles {
		stopRouteHandle(h)
	}
	if client != nil {
		_ = client.Close()
	}
}

func (m *TunnelManager) setState(state string, connected bool, lastErr string, latencyMs int64) {
	m.mu.Lock()
	changed := m.state != state || m.connected != connected || m.lastErr != lastErr
	m.state = state
	m.connected = connected
	m.lastErr = lastErr
	m.latencyMs = latencyMs
	if !connected {
		m.connectedAt = time.Time{}
	}
	m.mu.Unlock()
	if changed {
		m.notifyChange()
	}
}

func (m *TunnelManager) sendNotify(ctx context.Context, title, msg, level, key string) {
	if m.notifier == nil || !m.notifier.Enabled() {
		return
	}
	go m.notifier.Send(ctx, title, msg, level, key)
}

// Snapshot returns a thread-safe StatusResponse for the Web UI, CLI, and summary reporter.
func (m *TunnelManager) Snapshot(hostAPIAvail bool) StatusResponse {
	cfg := m.store.Config()
	sec := m.store.Secrets()
	kp := m.store.KeyPair()
	lanIP := m.store.LANIP()
	now := m.now()

	pubKey := ""
	if kp != nil {
		pubKey = kp.PublicKey
	}

	m.mu.Lock()
	resp := StatusResponse{
		Enabled:        cfg.Enabled,
		State:          m.state,
		Connected:      m.connected,
		LatencyMs:      m.latencyMs,
		ReconnectCount: m.reconnectCount,
		LastError:      m.lastErr,
		LANIP:          lanIP,
		PublicKey:      pubKey,
		AuthorizedLine: buildAuthorizedKeysLine(pubKey, cfg.Routes),
		Server:         cfg.Server,
		Gate: GatePublicStatus{
			GateSettings:       cfg.Gate,
			PasswordConfigured: sec.PasswordHash != "",
			TOTPConfigured:     sec.TOTPSecret != "",
		},
		HostAPIAvail: hostAPIAvail,
		Presets:      builtinPresets(),
		ServerTime:   now.UTC().Format(time.RFC3339),
	}
	if m.connected && !m.connectedAt.IsZero() {
		resp.ConnectedAt = m.connectedAt.UTC().Format(time.RFC3339)
		resp.UptimeSec = int64(now.Sub(m.connectedAt).Seconds())
	}

	routes := make([]RouteStatus, 0, len(cfg.Routes))
	for _, r := range cfg.Routes {
		rs := RouteStatus{
			Route:          r,
			ResolvedTarget: net.JoinHostPort(resolveRouteTargetHost(r, lanIP), strconv.Itoa(r.TargetPort)),
		}
		if r.Mode == "http" {
			scheme := r.TargetScheme
			if scheme == "" {
				scheme = "http"
			}
			rs.ResolvedTarget = scheme + "://" + rs.ResolvedTarget
		}
		if r.Enabled && r.ExpiresAt != "" {
			if exp, ok := parseExpiresAt(r.ExpiresAt); ok {
				rem := int64(exp.Sub(now).Seconds())
				if rem > 0 {
					rs.RemainingSec = rem
				}
			}
		}
		if st, ok := m.stats[r.ID]; ok {
			rs.Listening = st.listening
			rs.LastError = st.lastError
			rs.ActiveConns = st.counters.activeConns.Load()
			rs.TotalRequests = st.counters.totalRequests.Load()
			rs.RxBytes = st.counters.rxBytes.Load()
			rs.TxBytes = st.counters.txBytes.Load()
		}
		if rs.Listening {
			resp.ActiveRoutes++
		}
		resp.TotalConns += rs.ActiveConns
		resp.TotalRxBytes += rs.RxBytes
		resp.TotalTxBytes += rs.TxBytes
		routes = append(routes, rs)
	}
	m.mu.Unlock()

	resp.Routes = routes
	return resp
}

const (
	defaultLoopbackDNSPortNum = 1054
	loopbackDNSTimeout        = 3 * time.Second
)

var primaryTCPDial = func(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func defaultLoopbackDNSPort() int {
	v := strings.TrimSpace(os.Getenv("RPKG_DNS_PORT"))
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return p
	}
	return defaultLoopbackDNSPortNum
}

func isLiteralIPHost(host string) bool {
	if i := strings.IndexByte(host, '%'); i >= 0 {
		host = host[:i]
	}
	return net.ParseIP(host) != nil
}

// dialTCPWithLoopbackDNSFallback dials addr using the system resolver first.
// On cold boot when /etc/resolv.conf is empty, hostnames fall back to ZTEPlus's
// local loopback DNS (127.0.0.1:$RPKG_DNS_PORT, default 1054).
func dialTCPWithLoopbackDNSFallback(ctx context.Context, addr string) (net.Conn, error) {
	conn, primaryErr := primaryTCPDial(ctx, "tcp", addr)
	if primaryErr == nil {
		return conn, nil
	}
	if ctx.Err() != nil {
		return nil, primaryErr
	}
	host, port, splitErr := net.SplitHostPort(addr)
	if splitErr != nil || host == "" || isLiteralIPHost(host) {
		return nil, primaryErr
	}

	dnsPort := defaultLoopbackDNSPort()
	dnsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(dnsPort))
	resolver := &net.Resolver{
		PreferGo: true,
		Dial: func(rctx context.Context, network, _ string) (net.Conn, error) {
			d := net.Dialer{Timeout: loopbackDNSTimeout}
			switch network {
			case "tcp", "tcp4", "tcp6":
				network = "tcp4"
			default:
				network = "udp4"
			}
			return d.DialContext(rctx, network, dnsAddr)
		},
	}

	lookupCtx, cancel := context.WithTimeout(ctx, loopbackDNSTimeout)
	ips, lookupErr := resolver.LookupIPAddr(lookupCtx, host)
	cancel()
	if lookupErr != nil || len(ips) == 0 {
		if lookupErr != nil {
			return nil, fmt.Errorf("%w (loopback DNS %s lookup failed: %v)", primaryErr, dnsAddr, lookupErr)
		}
		return nil, fmt.Errorf("%w (loopback DNS %s returned no addresses)", primaryErr, dnsAddr)
	}

	var (
		d       net.Dialer
		lastErr error
	)
	for _, ip := range ips {
		if ctx.Err() != nil {
			break
		}
		conn, err := d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w (loopback DNS %s fallback dial failed: %v)", primaryErr, dnsAddr, lastErr)
	}
	return nil, primaryErr
}

func waitOrWake(ctx context.Context, d time.Duration, ch1, ch2 <-chan struct{}) bool {
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-ch1:
		return true
	case <-ch2:
		return true
	case <-timer.C:
		return true
	}
}
