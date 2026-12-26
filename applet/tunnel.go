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
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"
)

type activeRouteHandle struct {
	route     Route
	cancel    context.CancelFunc
	ln        net.Listener
	trackedLn *countingListener
	srv       *http.Server
}

type activeWildcardHandle struct {
	spec       WildcardConfig
	remoteAddr string
	cancel     context.CancelFunc
	ln         net.Listener
	trackedLn  *countingListener
	srv        *http.Server
}

type routeRuntimeState struct {
	counters  *routeCounters
	listening bool
	lastError string
}

// TunnelManager supervises a single resilient SSH client connection and all active
// reverse-forwarded HTTP/TCP routes on top of it.
type TunnelManager struct {
	store          *Store
	gate           *GateManager
	notifier       *hostNotifier
	pluginResolver *pluginPortResolver
	onChange       func()
	now            func() time.Time

	listenRetryBase time.Duration
	listenRetryMax  time.Duration

	wakeCh      chan struct{}
	reconnectCh chan struct{}
	reconcileCh chan struct{}

	cancel context.CancelFunc
	wg     sync.WaitGroup

	mu                  sync.Mutex
	state               string
	connected           bool
	connectedAt         time.Time
	latencyMs           int64
	reconnectCount      int64
	lastErr             string
	client              *ssh.Client
	activeServer        ServerConfig
	active              map[string]*activeRouteHandle
	stats               map[string]*routeRuntimeState
	wildcardHandle      *activeWildcardHandle
	wildcardListening   bool
	wildcardLastErr     string
	wildcardActiveConns atomic.Int64
	wildcardReqs        atomic.Int64
	wildcardStats       map[string]*routeCounters
	wasConnected        bool
}

func (m *TunnelManager) SetHostAPI(hostAPI *hostAPIClient) {
	m.mu.Lock()
	m.pluginResolver = newPluginPortResolver(hostAPI)
	m.mu.Unlock()
}

func newTunnelManager(store *Store, gate *GateManager, notifier *hostNotifier, onChange func()) *TunnelManager {
	return &TunnelManager{
		store:           store,
		gate:            gate,
		notifier:        notifier,
		onChange:        onChange,
		now:             time.Now,
		listenRetryBase: 5 * time.Second,
		listenRetryMax:  30 * time.Second,
		wakeCh:          make(chan struct{}, 1),
		reconnectCh:     make(chan struct{}, 1),
		reconcileCh:     make(chan struct{}, 1),
		state:           "disabled",
		active:          make(map[string]*activeRouteHandle),
		stats:           make(map[string]*routeRuntimeState),
		wildcardStats:   make(map[string]*routeCounters),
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
		m.activeServer = cfg.Server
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
		User:              srv.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(signer)},
		HostKeyAlgorithms: preferredHostKeyAlgorithms(srv.HostKeyType),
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

func (m *TunnelManager) hasPendingRemoteListeners() bool {
	cfg := m.store.Config()
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, r := range cfg.Routes {
		if r.Enabled && m.active[r.ID] == nil {
			return true
		}
	}
	if wildcardActive(cfg.Wildcard) && m.wildcardHandle == nil {
		return true
	}
	return false
}

func (m *TunnelManager) boundRemoteCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := len(m.active)
	if m.wildcardHandle != nil {
		n++
	}
	return n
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

	retryBase := m.listenRetryBase
	if retryBase <= 0 {
		retryBase = 5 * time.Second
	}
	retryMax := m.listenRetryMax
	if retryMax < retryBase {
		retryMax = 30 * time.Second
		if retryMax < retryBase {
			retryMax = retryBase
		}
	}

	var retryTimer *time.Timer
	var retryCh <-chan time.Time
	retryBackoff := retryBase
	stopRetryTimer := func() {
		if retryTimer != nil {
			if !retryTimer.Stop() {
				select {
				case <-retryTimer.C:
				default:
				}
			}
			retryTimer = nil
		}
		retryCh = nil
	}
	defer stopRetryTimer()

	scheduleRetry := func(reset bool) {
		stopRetryTimer()
		if !m.hasPendingRemoteListeners() {
			retryBackoff = retryBase
			return
		}
		if reset {
			retryBackoff = retryBase
		}
		retryTimer = time.NewTimer(retryBackoff)
		retryCh = retryTimer.C
	}
	scheduleRetry(true)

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
			scheduleRetry(true)
		case <-m.wakeCh:
			cur := m.store.Config()
			if !cur.Enabled || serverConfigChanged(srv, cur.Server) {
				return errors.New("服务器配置已更新")
			}
			m.reconcileRoutes(ctx, client)
			m.notifyChange()
			scheduleRetry(true)
		case <-retryCh:
			retryCh = nil
			retryTimer = nil
			cur := m.store.Config()
			if !cur.Enabled || serverConfigChanged(srv, cur.Server) {
				return errors.New("配置已变更，正在应用新连接")
			}
			before := m.boundRemoteCount()
			m.reconcileRoutes(ctx, client)
			after := m.boundRemoteCount()
			if after != before {
				m.notifyChange()
			}
			if m.hasPendingRemoteListeners() {
				if after > before {
					retryBackoff = retryBase
				} else {
					retryBackoff *= 2
					if retryBackoff > retryMax {
						retryBackoff = retryMax
					}
				}
				scheduleRetry(false)
			} else {
				retryBackoff = retryBase
			}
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
		a.HostKeyType != b.HostKeyType ||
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
		stopRouteHandleWithWatchdog(h, client)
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
		ln, err := clientListenWithWatchdog(ctx, client, remoteAddr)
		if err != nil {
			newErr := fmt.Sprintf("远端监听 %s 失败: %v（请检查 VPS authorized_keys permitlisten 与端口占用）", remoteAddr, err)
			m.mu.Lock()
			st := m.routeStateLocked(r.ID)
			prevErr := st.lastError
			st.listening = false
			st.lastError = newErr
			m.mu.Unlock()
			if prevErr != newErr {
				log.Printf("ssh-tunnel: remote listen %s (%s) failed: %v", remoteAddr, r.ID, err)
			}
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
				BaseContext:       func(net.Listener) context.Context { return rCtx },
				ReadHeaderTimeout: 15 * time.Second,
				IdleTimeout:       120 * time.Second,
			}
			trackedLn := newCountingListener(ln, &counters.activeConns)
			handle.srv = srv
			handle.trackedLn = trackedLn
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

	m.reconcileWildcard(ctx, client, cfg.Wildcard)
}

func (m *TunnelManager) wildcardCounters(id string) *routeCounters {
	m.mu.Lock()
	defer m.mu.Unlock()
	c, ok := m.wildcardStats[id]
	if !ok {
		c = &routeCounters{}
		m.wildcardStats[id] = c
	}
	return c
}

func (m *TunnelManager) reconcileWildcard(ctx context.Context, client *ssh.Client, wc WildcardConfig) {
	want := wildcardActive(wc)

	var toStop *activeWildcardHandle
	m.mu.Lock()
	validIDs := make(map[string]struct{}, len(wc.Services))
	for _, svc := range wc.Services {
		validIDs[svc.ID] = struct{}{}
	}
	for id := range m.wildcardStats {
		if _, ok := validIDs[id]; !ok {
			delete(m.wildcardStats, id)
		}
	}
	if m.wildcardHandle != nil && (!want || !wildcardSpecEqual(m.wildcardHandle.spec, wc)) {
		toStop = m.wildcardHandle
		m.wildcardHandle = nil
		m.wildcardListening = false
		m.wildcardLastErr = ""
	}
	if !want {
		m.wildcardListening = false
		m.wildcardLastErr = ""
	}
	already := m.wildcardHandle != nil
	resolver := m.pluginResolver
	m.mu.Unlock()

	stopWildcardHandleWithWatchdog(toStop, client)

	if !want || already {
		return
	}

	remoteAddr := net.JoinHostPort(wc.RemoteBind, strconv.Itoa(wc.RemotePort))
	ln, err := clientListenWithWatchdog(ctx, client, remoteAddr)
	if err != nil {
		newErr := fmt.Sprintf("泛域名单端口 %s 监听失败: %v（请检查 VPS authorized_keys permitlisten 与端口占用）", remoteAddr, err)
		m.mu.Lock()
		prevErr := m.wildcardLastErr
		m.wildcardListening = false
		m.wildcardLastErr = newErr
		m.mu.Unlock()
		if prevErr != newErr {
			log.Printf("ssh-tunnel: wildcard ingress listen %s failed: %v", remoteAddr, err)
		}
		return
	}

	wcCopy := wc.Clone()
	wCtx, wCancel := context.WithCancel(ctx)
	handler := buildWildcardHTTPHandler(wcCopy, m.store, m.gate, resolver, m.wildcardCounters, &m.wildcardReqs)
	srv := &http.Server{
		Handler:           handler,
		BaseContext:       func(net.Listener) context.Context { return wCtx },
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	trackedLn := newCountingListener(ln, &m.wildcardActiveConns)
	handle := &activeWildcardHandle{
		spec:       wcCopy,
		remoteAddr: remoteAddr,
		cancel:     wCancel,
		ln:         ln,
		trackedLn:  trackedLn,
		srv:        srv,
	}
	go func() {
		if err := srv.Serve(trackedLn); err != nil && !errors.Is(err, http.ErrServerClosed) && wCtx.Err() == nil {
			log.Printf("ssh-tunnel: wildcard ingress stopped: %v", err)
		}
	}()

	m.mu.Lock()
	m.wildcardHandle = handle
	m.wildcardListening = true
	m.wildcardLastErr = ""
	m.mu.Unlock()
	log.Printf("ssh-tunnel: wildcard ingress *.%s forwarding remote %s (%d services)",
		wcCopy.BaseDomain, remoteAddr, countEnabledIngress(wcCopy.Services))
}

const (
	reconcileCloseWatchdog = 5 * time.Second
	remoteListenWatchdog   = 10 * time.Second
)

func clientListenWithWatchdog(ctx context.Context, client *ssh.Client, remoteAddr string) (net.Listener, error) {
	type res struct {
		ln  net.Listener
		err error
	}
	ch := make(chan res, 1)
	go func() {
		ln, err := client.Listen("tcp", remoteAddr)
		ch <- res{ln: ln, err: err}
	}()
	timer := time.NewTimer(remoteListenWatchdog)
	defer timer.Stop()
	select {
	case r := <-ch:
		return r.ln, r.err
	case <-ctx.Done():
		_ = client.Close()
		r := <-ch
		if r.ln != nil {
			_ = r.ln.Close()
		}
		return nil, ctx.Err()
	case <-timer.C:
		_ = client.Close()
		r := <-ch
		if r.ln != nil {
			_ = r.ln.Close()
		}
		return nil, fmt.Errorf("远端端口监听超时（>%s），已断开重连", remoteListenWatchdog)
	}
}

func stopHTTPHandleLocal(cancel context.CancelFunc, trackedLn *countingListener, srv *http.Server, ln net.Listener, afterClientClosed bool) {
	if cancel != nil {
		cancel()
	}
	if trackedLn != nil {
		trackedLn.CloseAll()
	}
	if srv != nil {
		timeout := 2 * time.Second
		if afterClientClosed {
			timeout = 500 * time.Millisecond
		}
		shutCtx, shutCancel := context.WithTimeout(context.Background(), timeout)
		_ = srv.Shutdown(shutCtx)
		shutCancel()
		if trackedLn != nil {
			_ = trackedLn.Close()
		}
	} else if ln != nil {
		_ = ln.Close()
	}
}

func stopRouteHandle(h *activeRouteHandle) {
	if h == nil {
		return
	}
	stopHTTPHandleLocal(h.cancel, h.trackedLn, h.srv, h.ln, false)
}

func stopWildcardHandle(h *activeWildcardHandle) {
	if h == nil {
		return
	}
	stopHTTPHandleLocal(h.cancel, h.trackedLn, h.srv, h.ln, false)
}

// Live reconcile teardown guards listener close (which sends SSH cancel-tcpip-forward)
// with a bounded watchdog so a dead WAN cannot stall the supervisor loop.
func stopRouteHandleWithWatchdog(h *activeRouteHandle, client *ssh.Client) {
	if h == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		stopRouteHandle(h)
	}()
	select {
	case <-done:
	case <-time.After(reconcileCloseWatchdog):
		if client != nil {
			_ = client.Close()
		}
		<-done
	}
}

func stopWildcardHandleWithWatchdog(h *activeWildcardHandle, client *ssh.Client) {
	if h == nil {
		return
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		stopWildcardHandle(h)
	}()
	select {
	case <-done:
	case <-time.After(reconcileCloseWatchdog):
		if client != nil {
			_ = client.Close()
		}
		<-done
	}
}

func (m *TunnelManager) closeCurrentClient() {
	m.mu.Lock()
	client := m.client
	m.client = nil
	m.activeServer = ServerConfig{}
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
	wcHandle := m.wildcardHandle
	m.wildcardHandle = nil
	m.wildcardListening = false
	m.mu.Unlock()

	// Cancel contexts and close active/hijacked sockets locally FIRST (no SSH round-trip).
	for _, h := range handles {
		if h.cancel != nil {
			h.cancel()
		}
		if h.trackedLn != nil {
			h.trackedLn.CloseAll()
		}
	}
	if wcHandle != nil {
		if wcHandle.cancel != nil {
			wcHandle.cancel()
		}
		if wcHandle.trackedLn != nil {
			wcHandle.trackedLn.CloseAll()
		}
	}

	// Close ssh.Client BEFORE closing remote listeners so blocked cancel-tcpip-forward
	// ACKs over a dead PPPoE link unblock immediately without stalling teardown (H5).
	if client != nil {
		_ = client.Close()
	}

	for _, h := range handles {
		stopHTTPHandleLocal(nil, h.trackedLn, h.srv, h.ln, true)
	}
	if wcHandle != nil {
		stopHTTPHandleLocal(nil, wcHandle.trackedLn, wcHandle.srv, wcHandle.ln, true)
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
		AuthorizedLine: buildAuthorizedKeysLineWithWildcard(pubKey, cfg.Routes, cfg.Wildcard),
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

	wc := cfg.Wildcard
	wcStatus := WildcardStatus{
		Enabled:               wc.Enabled,
		BaseDomain:            wc.BaseDomain,
		RemoteBind:            wc.RemoteBind,
		RemotePort:            wc.RemotePort,
		ExternalAuthConfirmed: wc.ExternalAuthConfirmed,
		Listening:             m.wildcardListening,
		TotalRequests:         m.wildcardReqs.Load(),
		LastError:             m.wildcardLastErr,
		Services:              make([]IngressServiceStatus, 0, len(wc.Services)),
	}
	for _, svc := range wc.Services {
		scheme := svc.TargetScheme
		if scheme == "" {
			scheme = "http"
		}
		resolved := scheme + "://" + net.JoinHostPort(resolveRouteTargetHost(serviceToRoute(svc), lanIP), strconv.Itoa(svc.TargetPort))
		if svc.PluginID != "" {
			resolved = "插件动态端口 (" + svc.PluginID + ")"
		}
		ss := IngressServiceStatus{
			IngressService: svc,
			ResolvedTarget: resolved,
		}
		if wc.BaseDomain != "" && svc.Subdomain != "" {
			ss.FQDN = svc.Subdomain + "." + wc.BaseDomain
		}
		if c, ok := m.wildcardStats[svc.ID]; ok {
			ss.TotalRequests = c.totalRequests.Load()
			ss.RxBytes = c.rxBytes.Load()
			ss.TxBytes = c.txBytes.Load()
		}
		if svc.Enabled {
			wcStatus.ActiveCount++
		}
		resp.TotalRxBytes += ss.RxBytes
		resp.TotalTxBytes += ss.TxBytes
		wcStatus.Services = append(wcStatus.Services, ss)
	}
	resp.TotalConns += m.wildcardActiveConns.Load()
	m.mu.Unlock()

	resp.Routes = routes
	resp.Wildcard = wcStatus
	return resp
}

func (m *TunnelManager) isSameLiveSession(srv ServerConfig) bool {
	if m == nil {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.connected {
		return false
	}
	portA := srv.Port
	if portA == 0 {
		portA = 22
	}
	portB := m.activeServer.Port
	if portB == 0 {
		portB = 22
	}
	userA := strings.TrimSpace(srv.User)
	if userA == "" {
		userA = "zte-tunnel"
	}
	userB := strings.TrimSpace(m.activeServer.User)
	if userB == "" {
		userB = "zte-tunnel"
	}
	return strings.EqualFold(strings.TrimSpace(srv.Host), strings.TrimSpace(m.activeServer.Host)) &&
		portA == portB &&
		userA == userB
}

func (m *TunnelManager) isRemoteSpecListening(srv ServerConfig, spec string) bool {
	if !m.isSameLiveSession(srv) {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.connected {
		return false
	}
	for _, h := range m.active {
		if net.JoinHostPort(h.route.RemoteBind, strconv.Itoa(h.route.RemotePort)) == spec {
			return true
		}
	}
	if m.wildcardHandle != nil && m.wildcardListening && m.wildcardHandle.remoteAddr == spec {
		return true
	}
	return false
}

// TestConnection performs an immediate non-mutating SSH diagnostic check distinguishing
// invalid config, unreachable host/port, host key mismatch, public key rejection,
// PermitListen denial, and successful handshake with RTT latency.
func (m *TunnelManager) TestConnection(ctx context.Context, srv ServerConfig) ConnectionTestResult {
	cfg := m.store.Config()
	if strings.TrimSpace(srv.Host) == "" {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "请先填写 VPS 地址（IP 或域名）",
		}
	}
	if srv.Port == 0 {
		srv.Port = 22
	}
	if strings.TrimSpace(srv.User) == "" {
		srv.User = "zte-tunnel"
	}
	if err := validateHostInput(srv.Host); err != nil {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "VPS 地址无效：" + err.Error(),
		}
	}
	if srv.Port < 1 || srv.Port > 65535 {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "SSH 端口必须在 1–65535 之间",
		}
	}
	if !sshUserRE.MatchString(srv.User) {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "SSH 用户名格式无效",
		}
	}
	wantFP := strings.TrimSpace(srv.HostKeySHA256)
	if wantFP == "" || !hostKeyRE.MatchString(wantFP) {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "请先点击「探测并锁定指纹」获取有效的 SHA256 指纹",
		}
	}
	if srv.HostKeyType != "" && !hostKeyTypeRE.MatchString(srv.HostKeyType) {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "SSH HostKey 算法名称格式无效",
		}
	}

	kp := m.store.KeyPair()
	if kp == nil || kp.Signer == nil {
		return ConnectionTestResult{
			OK:      false,
			Code:    "invalid_config",
			Message: "本地 SSH 私钥不可用，请尝试轮换密钥",
		}
	}

	dialCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()

	addr := net.JoinHostPort(srv.Host, strconv.Itoa(srv.Port))
	start := time.Now()
	rawConn, err := dialTCPWithLoopbackDNSFallback(dialCtx, addr)
	if err != nil {
		return ConnectionTestResult{
			OK:      false,
			Code:    "unreachable",
			Message: fmt.Sprintf("VPS 地址或端口不可达（%s），请检查域名解析、SSH 端口与防火墙", addr),
			Detail:  err.Error(),
		}
	}
	if dl, ok := dialCtx.Deadline(); ok {
		_ = rawConn.SetDeadline(dl)
	}

	var (
		gotFP    string
		gotType  string
		mismatch bool
	)
	errMismatch := errors.New("hostkey mismatch")
	sshCfg := &ssh.ClientConfig{
		User:              srv.User,
		Auth:              []ssh.AuthMethod{ssh.PublicKeys(kp.Signer)},
		HostKeyAlgorithms: preferredHostKeyAlgorithms(srv.HostKeyType),
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			gotFP = ssh.FingerprintSHA256(key)
			gotType = key.Type()
			if subtle.ConstantTimeCompare([]byte(gotFP), []byte(wantFP)) != 1 {
				mismatch = true
				return errMismatch
			}
			return nil
		},
		Timeout: 10 * time.Second,
	}

	conn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, sshCfg)
	if err != nil {
		_ = rawConn.Close()
		if mismatch {
			return ConnectionTestResult{
				OK:            false,
				Code:          "hostkey_mismatch",
				Message:       fmt.Sprintf("服务器 SSH 指纹不匹配（期望 %s，实际 %s · %s），请点击「探测并锁定指纹」重新锁定", wantFP, gotFP, gotType),
				Detail:        err.Error(),
				HostKeyType:   gotType,
				HostKeySHA256: gotFP,
			}
		}
		errLower := strings.ToLower(err.Error())
		if strings.Contains(errLower, "unable to authenticate") || strings.Contains(errLower, "no supported methods remain") {
			return ConnectionTestResult{
				OK:            false,
				Code:          "auth_rejected",
				Message:       fmt.Sprintf("VPS 拒绝了路由器公钥，请将受限 authorized_keys 行写入 /home/%s/.ssh/authorized_keys 并确认权限为 600", srv.User),
				Detail:        err.Error(),
				HostKeyType:   gotType,
				HostKeySHA256: gotFP,
			}
		}
		return ConnectionTestResult{
			OK:            false,
			Code:          "handshake_failed",
			Message:       "SSH 握手失败：" + err.Error(),
			Detail:        err.Error(),
			HostKeyType:   gotType,
			HostKeySHA256: gotFP,
		}
	}

	client := ssh.NewClient(conn, chans, reqs)
	defer client.Close()
	rttMs := time.Since(start).Milliseconds()

	// Collect active remote listen specs to probe PermitListen authorization.
	seen := map[string]struct{}{}
	var specs []string
	addSpec := func(bind string, port int) {
		if port < 1024 || port > 65535 {
			return
		}
		if bind == "" {
			bind = "127.0.0.1"
		}
		spec := net.JoinHostPort(bind, strconv.Itoa(port))
		if _, ok := seen[spec]; ok {
			return
		}
		seen[spec] = struct{}{}
		specs = append(specs, spec)
	}
	for _, r := range cfg.Routes {
		if r.Enabled {
			addSpec(r.RemoteBind, r.RemotePort)
		}
	}
	if wildcardActive(cfg.Wildcard) {
		addSpec(cfg.Wildcard.RemoteBind, cfg.Wildcard.RemotePort)
	}

	var rejected []string
	var details []string
	var tested []string
	var skipped []string
	for _, spec := range specs {
		if m.isRemoteSpecListening(srv, spec) {
			skipped = append(skipped, spec)
			continue
		}
		ln, lerr := client.Listen("tcp", spec)
		if lerr != nil {
			rejected = append(rejected, spec)
			details = append(details, fmt.Sprintf("%s: %v", spec, lerr))
			continue
		}
		_ = ln.Close()
		tested = append(tested, spec)
	}

	if len(rejected) > 0 {
		return ConnectionTestResult{
			OK:            false,
			Code:          "permitlisten_denied",
			Message:       fmt.Sprintf("SSH 已连通（延迟 %dms），但 VPS 拒绝监听端口 %s，请同步更新 authorized_keys 中的 permitlisten 并检查端口是否被占用", rttMs, strings.Join(rejected, "、")),
			Detail:        strings.Join(details, "; "),
			LatencyMs:     rttMs,
			HostKeyType:   gotType,
			HostKeySHA256: gotFP,
			TestedPorts:   tested,
			SkippedPorts:  skipped,
			RejectedPorts: rejected,
		}
	}

	msg := fmt.Sprintf("连接测试通过（%s · 延迟 %dms）", gotType, rttMs)
	if len(tested) > 0 && len(skipped) > 0 {
		msg = fmt.Sprintf("连接与 %d 个映射端口全部通过，另 %d 个运行中端口已跳过重复绑定探测（%s · 延迟 %dms）", len(tested), len(skipped), gotType, rttMs)
	} else if len(tested) > 0 {
		msg = fmt.Sprintf("连接与 %d 个映射端口全部通过（%s · 延迟 %dms）", len(tested), gotType, rttMs)
	} else if len(skipped) > 0 {
		msg = fmt.Sprintf("连接测试通过（%d 个运行中端口已跳过重复绑定探测 · %s · 延迟 %dms）", len(skipped), gotType, rttMs)
	}
	return ConnectionTestResult{
		OK:            true,
		Code:          "ok",
		Message:       msg,
		LatencyMs:     rttMs,
		HostKeyType:   gotType,
		HostKeySHA256: gotFP,
		TestedPorts:   tested,
		SkippedPorts:  skipped,
	}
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
