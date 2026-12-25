package applet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// B1: Wildcard fail-closed authentication for discovered plugins & gated services.
func TestB1WildcardFailClosedAuth(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Gate is OFF by default and ExternalAuthConfirmed is false: saving an enabled plugin or gated service MUST fail.
	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled:    true,
		BaseDomain: "home.example.com",
		RemotePort: 19443,
		Services: []IngressService{
			{ID: "ddns", Name: "DDNS", PluginID: "ddns", Subdomain: "ddns", Enabled: true, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 18080, RequireGate: false},
		},
	}); err == nil {
		t.Fatal("expected B1 validation error for enabled plugin service without Gate or ExternalAuthConfirmed")
	}

	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled:    true,
		BaseDomain: "home.example.com",
		RemotePort: 19443,
		Services: []IngressService{
			{ID: "panel", Name: "Panel", Subdomain: "panel", Enabled: true, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 9099, RequireGate: true},
		},
	}); err == nil {
		t.Fatal("expected B1 validation error for gated service without Gate or ExternalAuthConfirmed")
	}

	// Confirming ExternalAuth allows saving.
	cfg, err := store.UpdateWildcard(WildcardConfig{
		Enabled:               true,
		BaseDomain:            "home.example.com",
		RemotePort:            19443,
		ExternalAuthConfirmed: true,
		Services: []IngressService{
			{ID: "panel", Name: "Panel", Subdomain: "panel", Enabled: true, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 9099, RequireGate: true},
		},
	})
	if err != nil {
		t.Fatalf("expected save with ExternalAuthConfirmed to succeed: %v", err)
	}

	// Enabling Gate and turning off ExternalAuthConfirmed also succeeds, then disabling Gate MUST be rejected.
	if _, _, err := store.UpdateGate(GateSettings{Enabled: true, Mode: "totp", SessionHours: 12}, ""); err != nil {
		t.Fatal(err)
	}
	cfg.Wildcard.ExternalAuthConfirmed = false
	cfg, err = store.UpdateWildcard(cfg.Wildcard)
	if err != nil {
		t.Fatalf("expected save with Gate enabled to succeed: %v", err)
	}
	if _, _, err := store.UpdateGate(GateSettings{Enabled: false, Mode: "totp", SessionHours: 12}, ""); err == nil {
		t.Fatal("expected disabling Gate while wildcard service requires auth to fail")
	}

	// Runtime fail-closed: even if in-memory/config state lost both Gate & ExternalAuthConfirmed, handler returns 403!
	tampered := cfg.Clone()
	tampered.Gate.Enabled = false
	tampered.Wildcard.ExternalAuthConfirmed = false
	store.mu.Lock()
	store.cfg = tampered
	store.mu.Unlock()

	var total atomic.Int64
	h := buildWildcardHTTPHandler(tampered.Wildcard, store, newGateManager(store), nil, nil, &total)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://panel.home.example.com/", nil)
	req.Host = "panel.home.example.com"
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "auth_required") {
		t.Fatalf("expected runtime 403 auth_required, got %d %s", rec.Code, rec.Body.String())
	}
}

// H3: Discovered plugin live port resolution (5s cache + refresh on dial error + 503 when stopped/no HTTP port).
func TestH3LivePluginPortResolution(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := store.UpdateGate(GateSettings{Enabled: true, Mode: "totp", SessionHours: 12}, ""); err != nil {
		t.Fatal(err)
	}
	// Mark external auth confirmed so handler forwards directly without gate cookie in this test.
	wc := WildcardConfig{
		Enabled:               true,
		BaseDomain:            "home.example.com",
		RemotePort:            19443,
		ExternalAuthConfirmed: true,
		Services: []IngressService{
			{ID: "ddns", Name: "DDNS", PluginID: "ddns", Subdomain: "ddns", Enabled: true, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 0, RequireGate: false},
		},
	}
	cfg, err := store.UpdateWildcard(wc)
	if err != nil {
		t.Fatal(err)
	}

	// Backend #1 (then closed & replaced by Backend #2 simulating dynamic port restart).
	be1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "FROM-BE1")
	}))
	u1, _ := url.Parse(be1.URL)
	_, p1Str, _ := net.SplitHostPort(u1.Host)
	p1, _ := strconv.Atoi(p1Str)

	be2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "FROM-BE2")
	}))
	defer be2.Close()
	u2, _ := url.Parse(be2.URL)
	_, p2Str, _ := net.SplitHostPort(u2.Host)
	p2, _ := strconv.Atoi(p2Str)

	var (
		mu      sync.Mutex
		curPort = p1
		running = true
		fetches int
	)
	resolver := &pluginPortResolver{
		now: time.Now,
		ttl: 5 * time.Second,
		fetch: func(context.Context) ([]HostPlugin, bool, error) {
			mu.Lock()
			defer mu.Unlock()
			fetches++
			return []HostPlugin{{
				ID:              "ddns",
				Name:            "DDNS",
				Running:         running,
				ActiveAdminPort: curPort,
			}}, true, nil
		},
	}

	var total atomic.Int64
	h := buildWildcardHTTPHandler(cfg.Wildcard, store, newGateManager(store), resolver, nil, &total)

	// 1) Initial request resolves live port p1 and caches it.
	for i := 0; i < 2; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "https://ddns.home.example.com/", nil)
		req.Host = "ddns.home.example.com"
		h.ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Body.String() != "FROM-BE1" {
			t.Fatalf("req %d expected FROM-BE1, got %d %q", i, rec.Code, rec.Body.String())
		}
	}
	mu.Lock()
	if fetches != 1 {
		mu.Unlock()
		t.Fatalf("expected 5s cache to serve 2 requests with 1 fetch, got %d", fetches)
	}
	mu.Unlock()

	// 2) Close be1 and move live port to p2 -> dial error triggers force-refresh and retries GET cleanly!
	be1.Close()
	mu.Lock()
	curPort = p2
	mu.Unlock()
	rec2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "https://ddns.home.example.com/", nil)
	req2.Host = "ddns.home.example.com"
	h.ServeHTTP(rec2, req2)
	if rec2.Code != 200 || rec2.Body.String() != "FROM-BE2" {
		t.Fatalf("expected automatic refresh & retry to FROM-BE2, got %d %q", rec2.Code, rec2.Body.String())
	}

	// 3) Stopped plugin -> 503 fail-closed.
	mu.Lock()
	running = false
	mu.Unlock()
	resolver.mu.Lock()
	resolver.fetchedAt = time.Time{}
	resolver.mu.Unlock()
	rec3 := httptest.NewRecorder()
	req3 := httptest.NewRequest(http.MethodGet, "https://ddns.home.example.com/", nil)
	req3.Host = "ddns.home.example.com"
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for stopped plugin, got %d %s", rec3.Code, rec3.Body.String())
	}

	// 4) Raw TCP lan_ports are ignored (no HTTP UI port -> rejected).
	if _, ok := resolvePluginHTTPPort(HostPlugin{ID: "iperf", Running: true, LANPorts: []string{"5201/tcp"}}, "192.168.5.1"); ok {
		t.Fatal("raw TCP lan_ports must not be resolved as HTTP UI port")
	}
	// Valid loopback/LAN direct_ui_url is accepted; external host URL is rejected.
	if tgt, ok := resolvePluginHTTPPort(HostPlugin{ID: "ui", Running: true, DirectUIURL: "http://192.168.5.1:8088/"}, "192.168.5.1"); !ok || tgt.port != 8088 {
		t.Fatalf("expected LAN direct_ui_url accepted, got %+v ok=%v", tgt, ok)
	}
	if _, ok := resolvePluginHTTPPort(HostPlugin{ID: "evil", Running: true, DirectUIURL: "http://10.20.30.40:8088/"}, "192.168.5.1"); ok {
		t.Fatal("non-loopback/non-LAN direct_ui_url must be rejected")
	}
}

// H4: CloseAll immediately terminates active/hijacked WebSocket & SSE streams on teardown.
func TestH4CountingListenerCloseAllDropsActiveStreams(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var active atomic.Int64
	tracked := newCountingListener(rawLn, &active)
	ctx, cancel := context.WithCancel(context.Background())

	sseStarted := make(chan struct{})
	srv := &http.Server{
		BaseContext: func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: open\n\n")
			fl.Flush()
			close(sseStarted)
			<-r.Context().Done()
		}),
	}
	go func() { _ = srv.Serve(tracked) }()

	conn, err := net.DialTimeout("tcp", rawLn.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_, _ = io.WriteString(conn, "GET /sse HTTP/1.1\r\nHost: x.example.com\r\n\r\n")
	<-sseStarted

	if active.Load() != 1 {
		t.Fatalf("expected 1 active tracked conn, got %d", active.Load())
	}

	start := time.Now()
	stopHTTPHandleLocal(cancel, tracked, srv, rawLn, false)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("teardown took too long (%s), active stream was not dropped", elapsed)
	}

	_ = conn.SetReadDeadline(time.Now().Add(1 * time.Second))
	_, err = io.ReadAll(conn)
	if err != nil && !errors.Is(err, io.EOF) {
		// Connection reset or EOF both confirm immediate drop.
		t.Logf("stream closed with: %v", err)
	}
	if active.Load() != 0 {
		t.Fatalf("expected 0 active conns after CloseAll, got %d", active.Load())
	}
}

// H5: closeCurrentClient closes ssh.Client BEFORE closing remote listeners so dead WAN cannot stall.
func TestH5TeardownOrderClientClosedBeforeListener(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range store.Config().Routes {
		_, _ = store.DeleteRoute(r.ID)
	}
	rPort := freeTCPPort(t)
	if _, _, err := store.UpsertRoute(Route{
		ID: "panel", Name: "Panel", Enabled: true, Mode: "http",
		RemoteBind: "127.0.0.1", RemotePort: rPort, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 9099,
	}, true); err != nil {
		t.Fatal(err)
	}

	srv := startMultiKeySSHServer(t, store.KeyPair().Signer.PublicKey())
	host, port := srv.addr()
	en := true
	if _, err := store.UpdateServer(&en, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	}); err != nil {
		t.Fatal(err)
	}
	mgr := newTunnelManager(store, newGateManager(store), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr.Start(ctx)

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && (!mgr.Snapshot(false).Connected || mgr.Snapshot(false).ActiveRoutes != 1) {
		time.Sleep(25 * time.Millisecond)
	}
	if snap := mgr.Snapshot(false); !snap.Connected || snap.ActiveRoutes != 1 {
		t.Fatalf("tunnel/route did not connect: %+v", snap)
	}

	start := time.Now()
	mgr.closeCurrentClient()
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("closeCurrentClient stalled: %s", elapsed)
	}
	if mgr.Snapshot(false).Connected {
		t.Fatal("expected disconnected after closeCurrentClient")
	}
}

// H6: Fail-closed statfs check + candidate persisted before mutating in-memory Config.
func TestH6FailClosedFlashFloorAndAtomicMemoryUpdate(t *testing.T) {
	var (
		mu      sync.Mutex
		freeVal uint64 = minFreeFlash + 64*1024
		freeErr error
	)
	dir := t.TempDir()
	store, err := newStore(dir, "192.168.5.1", func(string) (uint64, error) {
		mu.Lock()
		defer mu.Unlock()
		return freeVal, freeErr
	})
	if err != nil {
		t.Fatal(err)
	}

	// statfs error MUST fail closed and leave in-memory config unchanged.
	before := store.Config()
	mu.Lock()
	freeErr = errors.New("statfs io error")
	mu.Unlock()
	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled: true, BaseDomain: "home.example.com", RemotePort: 19443, ExternalAuthConfirmed: true,
	}); err == nil {
		t.Fatal("expected fail-closed error on statfs failure")
	}
	if store.Config().Wildcard.Enabled != before.Wildcard.Enabled {
		t.Fatal("in-memory config mutated despite failed statfs check")
	}

	// Tight space right at minFreeFlash + 100 B (less than serialized payload + 4096) MUST fail closed.
	mu.Lock()
	freeErr = nil
	freeVal = minFreeFlash + 100
	mu.Unlock()
	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled: true, BaseDomain: "home.example.com", RemotePort: 19443, ExternalAuthConfirmed: true,
	}); err == nil {
		t.Fatal("expected space check failure when free space lacks write size + 4096 reserve")
	}
	if store.Config().Wildcard.Enabled {
		t.Fatal("in-memory config mutated despite failed space check")
	}

	// Read-only dir failure on atomic write leaves in-memory config untouched.
	roDir := t.TempDir()
	roStore, err := newStore(roDir, "192.168.5.1", func(string) (uint64, error) {
		return minFreeFlash + 1024*1024, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(roDir, 0o500); err != nil {
		t.Skip("cannot chmod dir")
	}
	defer func() { _ = os.Chmod(roDir, 0o700) }()
	if _, err := roStore.UpdateWildcard(WildcardConfig{
		Enabled: true, BaseDomain: "home.example.com", RemotePort: 19443, ExternalAuthConfirmed: true,
	}); err == nil {
		// Root users can still write 0500 dirs; skip assertion if running as root.
		if os.Geteuid() != 0 {
			t.Fatal("expected write failure in read-only dir")
		}
	} else if roStore.Config().Wildcard.Enabled {
		t.Fatal("in-memory config mutated despite atomic write failure")
	}
	_ = filepath.Join(dir, "config.json")
}

// H8 + M4 + M6: Safe VPS script, disabled routes omitted + IPv6 remote bind, empty authorized_keys has no port-forwarding.
func TestH8M4M6GuidesAndAuthorizedKeysHardening(t *testing.T) {
	pub := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITestKey zteplus-ssh-tunnel"

	// M6: zero listeners -> restrict ONLY (NO port-forwarding).
	emptyAuth := buildAuthorizedKeysLineWithWildcard(pub, nil, WildcardConfig{})
	if emptyAuth != "restrict "+pub || strings.Contains(emptyAuth, "port-forwarding") {
		t.Fatalf("M6 failed: empty listeners must emit 'restrict <pub>', got %q", emptyAuth)
	}

	// M4 + H8: disabled route omitted from CF/Caddy/Nginx/SSHJump; IPv6 ::1 formatted as [::1]:port; safe VPS script.
	cfg := Config{
		Server: ServerConfig{Host: "vps.example.com", Port: 22, User: "zte-tunnel", PublicDomain: "home.example.com"},
		Routes: []Route{
			{ID: "enabled-v6", Name: "EnabledV6", Enabled: true, Mode: "http", RemoteBind: "::1", RemotePort: 19099, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 9099, Subdomain: "panel"},
			{ID: "disabled-r", Name: "DisabledRoute", Enabled: false, Mode: "http", RemoteBind: "127.0.0.1", RemotePort: 19080, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 80, Subdomain: "stock"},
		},
		Wildcard: WildcardConfig{Enabled: true, BaseDomain: "home.example.com", RemoteBind: "::1", RemotePort: 19443},
	}
	g := buildGuideBundle(cfg, pub, time.Now())

	// H8 checks.
	if !strings.Contains(g.VPSSetupScript, `grep -v 'zteplus-ssh-tunnel'`) ||
		!strings.Contains(g.VPSSetupScript, `拒绝修改 root`) ||
		!strings.Contains(g.VPSSetupScript, `*/nologin|*/false`) ||
		strings.Contains(g.VPSSetupScript, `> /home/`) {
		t.Fatalf("H8 failed: VPS script is unsafe or truncates authorized_keys:\n%s", g.VPSSetupScript)
	}

	// M4 checks: enabled IPv6 endpoint uses [::1]:port and disabled route is omitted.
	for name, doc := range map[string]string{
		"cloudflared": g.CloudflaredYAML,
		"caddy":       g.Caddyfile,
		"nginx":       g.NginxConf,
		"ssh_jump":    g.SSHJumpConfig,
	} {
		if strings.Contains(doc, "19080") || strings.Contains(doc, "DisabledRoute") {
			t.Fatalf("M4 failed: %s leaked disabled route:\n%s", name, doc)
		}
		if !strings.Contains(doc, "[::1]:19099") || !strings.Contains(doc, "[::1]:19443") {
			t.Fatalf("M4 failed: %s missing bracketed IPv6 endpoint:\n%s", name, doc)
		}
	}

	// Ensure root config.json sample stays valid.
	b, _ := json.Marshal(g)
	if len(b) == 0 {
		t.Fatal("empty guide bundle JSON")
	}
}

// M5: TestConnection must NOT skip an already-listening port when testing a DIFFERENT (host, port, user).
func TestM5TestConnectionSkipsOnlyMatchingLiveSession(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range store.Config().Routes {
		_, _ = store.DeleteRoute(r.ID)
	}
	testPort := freeTCPPort(t)
	if _, _, err := store.UpsertRoute(Route{
		ID: "panel", Name: "Panel", Enabled: true, Mode: "http",
		RemoteBind: "127.0.0.1", RemotePort: testPort, TargetScheme: "http", TargetHost: "127.0.0.1", TargetPort: 9099,
	}, true); err != nil {
		t.Fatal(err)
	}

	srv := startMultiKeySSHServer(t, store.KeyPair().Signer.PublicKey())
	host, port := srv.addr()
	srv.mu.Lock()
	srv.denyPorts[testPort] = true
	srv.mu.Unlock()

	mgr := newTunnelManager(store, newGateManager(store), nil, nil)
	mgr.mu.Lock()
	mgr.connected = true
	mgr.activeServer = ServerConfig{Host: host, Port: port, User: "zte-tunnel"}
	mgr.active["panel"] = &activeRouteHandle{route: Route{RemoteBind: "127.0.0.1", RemotePort: testPort}}
	mgr.mu.Unlock()

	// Different user MUST still probe testPort (and hit permitlisten_denied here)!
	resDiff := mgr.TestConnection(context.Background(), ServerConfig{
		Host: host, Port: port, User: "other-user", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	})
	if resDiff.OK || resDiff.Code != "permitlisten_denied" || len(resDiff.SkippedPorts) != 0 {
		t.Fatalf("expected different user NOT to skip live port, got %+v", resDiff)
	}

	// Same (host, port, user) skips cleanly and reports SkippedPorts!
	resSame := mgr.TestConnection(context.Background(), ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	})
	wantSpec := fmt.Sprintf("127.0.0.1:%d", testPort)
	if !resSame.OK || len(resSame.SkippedPorts) != 1 || resSame.SkippedPorts[0] != wantSpec {
		t.Fatalf("expected matching session to skip %s, got %+v", wantSpec, resSame)
	}
}
