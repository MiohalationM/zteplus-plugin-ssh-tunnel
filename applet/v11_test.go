package applet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

type multiKeySSHServer struct {
	ln         net.Listener
	ecdsaKey   ssh.Signer
	ed25519Key ssh.Signer
	ecdsaFP    string
	ed25519FP  string
	allowedPub ssh.PublicKey
	mu         sync.Mutex
	rejectAuth bool
	denyPorts  map[int]bool
	connCount  int
	forwarded  map[string]net.Listener
	wg         sync.WaitGroup
}

func startMultiKeySSHServer(t *testing.T, allowedPub ssh.PublicKey) *multiKeySSHServer {
	t.Helper()
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ecSigner, err := ssh.NewSignerFromKey(ecPriv)
	if err != nil {
		t.Fatal(err)
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edSigner, err := ssh.NewSignerFromKey(edPriv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &multiKeySSHServer{
		ln:         ln,
		ecdsaKey:   ecSigner,
		ed25519Key: edSigner,
		ecdsaFP:    ssh.FingerprintSHA256(ecSigner.PublicKey()),
		ed25519FP:  ssh.FingerprintSHA256(edSigner.PublicKey()),
		allowedPub: allowedPub,
		denyPorts:  map[int]bool{},
		forwarded:  map[string]net.Listener{},
	}
	s.wg.Add(1)
	go s.serve()
	t.Cleanup(s.close)
	return s
}

func (s *multiKeySSHServer) addr() (string, int) {
	h, pStr, _ := net.SplitHostPort(s.ln.Addr().String())
	p, _ := strconv.Atoi(pStr)
	return h, p
}

func (s *multiKeySSHServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for k, l := range s.forwarded {
		_ = l.Close()
		delete(s.forwarded, k)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *multiKeySSHServer) serve() {
	defer s.wg.Done()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			reject := s.rejectAuth
			allowed := s.allowedPub
			s.mu.Unlock()
			if reject {
				return nil, fmt.Errorf("public key rejected")
			}
			if allowed == nil || bytes.Equal(key.Marshal(), allowed.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown key")
		},
	}
	// Deliberately add ECDSA FIRST so Go's default ECDSA-first client would pick ECDSA.
	cfg.AddHostKey(s.ecdsaKey)
	cfg.AddHostKey(s.ed25519Key)

	for {
		raw, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer c.Close()
			sConn, chans, reqs, err := ssh.NewServerConn(c, cfg)
			if err != nil {
				return
			}
			s.mu.Lock()
			s.connCount++
			s.mu.Unlock()
			defer sConn.Close()
			go func() {
				for nc := range chans {
					_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
				}
			}()
			connForwards := map[string]net.Listener{}
			defer func() {
				for k, l := range connForwards {
					_ = l.Close()
					s.mu.Lock()
					delete(s.forwarded, k)
					s.mu.Unlock()
				}
			}()
			for req := range reqs {
				switch req.Type {
				case "tcpip-forward":
					var p struct {
						Addr string
						Port uint32
					}
					if err := ssh.Unmarshal(req.Payload, &p); err != nil {
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
						continue
					}
					s.mu.Lock()
					denied := s.denyPorts[int(p.Port)]
					s.mu.Unlock()
					if denied {
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
						continue
					}
					bindAddr := net.JoinHostPort(p.Addr, strconv.Itoa(int(p.Port)))
					fln, err := net.Listen("tcp", bindAddr)
					if err != nil {
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
						continue
					}
					actualPort := uint32(fln.Addr().(*net.TCPAddr).Port)
					connForwards[bindAddr] = fln
					s.mu.Lock()
					s.forwarded[bindAddr] = fln
					s.mu.Unlock()
					if req.WantReply {
						var reply [4]byte
						binary.BigEndian.PutUint32(reply[:], actualPort)
						_ = req.Reply(true, reply[:])
					}
					go func(bindHost string, bindPort uint32, l net.Listener) {
						for {
							ic, err := l.Accept()
							if err != nil {
								return
							}
							go func(in net.Conn) {
								defer in.Close()
								oh, opStr, _ := net.SplitHostPort(in.RemoteAddr().String())
								op, _ := strconv.Atoi(opStr)
								payload := ssh.Marshal(struct {
									DestAddr   string
									DestPort   uint32
									OriginAddr string
									OriginPort uint32
								}{bindHost, bindPort, oh, uint32(op)})
								ch, chReqs, err := sConn.OpenChannel("forwarded-tcpip", payload)
								if err != nil {
									return
								}
								defer ch.Close()
								go ssh.DiscardRequests(chReqs)
								done := make(chan struct{}, 2)
								go func() { _, _ = io.Copy(ch, in); _ = ch.CloseWrite(); done <- struct{}{} }()
								go func() { _, _ = io.Copy(in, ch); done <- struct{}{} }()
								<-done
								<-done
							}(ic)
						}
					}(p.Addr, actualPort, fln)
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}(raw)
	}
}

func TestHostKeyAlgorithmPriorityMultiKeyServer(t *testing.T) {
	// 1) Ordering checks for preferredHostKeyAlgorithms.
	def := preferredHostKeyAlgorithms("")
	if def[0] != ssh.KeyAlgoED25519 || def[1] != ssh.KeyAlgoECDSA256 || def[len(def)-1] != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("unexpected default HostKeyAlgorithms: %v", def)
	}
	ecFirst := preferredHostKeyAlgorithms(ssh.KeyAlgoECDSA256)
	if ecFirst[0] != ssh.KeyAlgoECDSA256 || len(ecFirst) != len(def) {
		t.Fatalf("expected ECDSA first without duplicates, got %v", ecFirst)
	}
	rsaFirst := preferredHostKeyAlgorithms(ssh.KeyAlgoRSA)
	if rsaFirst[0] != ssh.KeyAlgoRSASHA512 || rsaFirst[1] != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("expected rsa-sha2-512/256 first for ssh-rsa, got %v", rsaFirst)
	}

	// 2) Live multi-key SSH server (ECDSA added BEFORE ED25519).
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := startMultiKeySSHServer(t, store.KeyPair().Signer.PublicKey())
	host, port := srv.addr()
	ctx := context.Background()

	// Default probe must prefer ED25519 over ECDSA!
	probe, err := probeSSHHostKey(ctx, host, port)
	if err != nil {
		t.Fatalf("probeSSHHostKey: %v", err)
	}
	if probe.KeyType != ssh.KeyAlgoED25519 || probe.FingerprintSHA256 != srv.ed25519FP {
		t.Fatalf("probe picked %s (%s), want %s (%s)", probe.KeyType, probe.FingerprintSHA256, ssh.KeyAlgoED25519, srv.ed25519FP)
	}

	mgr := newTunnelManager(store, newGateManager(store), nil, nil)

	// Empty HostKeyType dials ED25519 first.
	if c, _, err := mgr.dialSSH(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP,
	}, store.KeyPair().Signer); err != nil {
		t.Fatalf("dialSSH default ED25519 failed: %v", err)
	} else {
		_ = c.Close()
	}

	// Explicit ED25519 matches ED25519.
	if c, _, err := mgr.dialSSH(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	}, store.KeyPair().Signer); err != nil {
		t.Fatalf("dialSSH explicit ED25519 failed: %v", err)
	} else {
		_ = c.Close()
	}

	// Explicit ECDSA matches ECDSA even though ED25519 is default!
	if c, _, err := mgr.dialSSH(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ecdsaFP, HostKeyType: ssh.KeyAlgoECDSA256,
	}, store.KeyPair().Signer); err != nil {
		t.Fatalf("dialSSH explicit ECDSA failed: %v", err)
	} else {
		_ = c.Close()
	}

	// Explicit ECDSA with ED25519 fingerprint must fail mismatch!
	if _, _, err := mgr.dialSSH(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoECDSA256,
	}, store.KeyPair().Signer); err == nil || !strings.Contains(err.Error(), "指纹不匹配") {
		t.Fatalf("expected mismatch when HostKeyType=ECDSA with ED25519 FP, got %v", err)
	}
}

func TestConnectionDiagnosticsAllCodes(t *testing.T) {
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
	mgr := newTunnelManager(store, newGateManager(store), nil, nil)
	ctx := context.Background()

	// 1) invalid_config
	if res := mgr.TestConnection(ctx, ServerConfig{}); res.OK || res.Code != "invalid_config" {
		t.Fatalf("expected invalid_config, got %+v", res)
	}

	// 2) unreachable
	closedPort := freeTCPPort(t)
	if res := mgr.TestConnection(ctx, ServerConfig{
		Host: "127.0.0.1", Port: closedPort, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP,
	}); res.OK || res.Code != "unreachable" {
		t.Fatalf("expected unreachable, got %+v", res)
	}

	// 3) hostkey_mismatch
	if res := mgr.TestConnection(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel",
		HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}); res.OK || res.Code != "hostkey_mismatch" || res.HostKeySHA256 != srv.ed25519FP {
		t.Fatalf("expected hostkey_mismatch with captured FP, got %+v", res)
	}

	// 4) auth_rejected
	srv.mu.Lock()
	srv.rejectAuth = true
	srv.mu.Unlock()
	if res := mgr.TestConnection(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	}); res.OK || res.Code != "auth_rejected" {
		t.Fatalf("expected auth_rejected, got %+v", res)
	}
	srv.mu.Lock()
	srv.rejectAuth = false
	srv.mu.Unlock()

	// 5) permitlisten_denied
	srv.mu.Lock()
	srv.denyPorts[testPort] = true
	srv.mu.Unlock()
	if res := mgr.TestConnection(ctx, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	}); res.OK || res.Code != "permitlisten_denied" || len(res.RejectedPorts) != 1 {
		t.Fatalf("expected permitlisten_denied, got %+v", res)
	}
	srv.mu.Lock()
	delete(srv.denyPorts, testPort)
	srv.mu.Unlock()

	// 6) ok (via HTTP endpoint POST /api/server/test, plus empty body fallback!)
	en := false
	if _, err := store.UpdateServer(&en, ServerConfig{
		Host: host, Port: port, User: "zte-tunnel", HostKeySHA256: srv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	}); err != nil {
		t.Fatal(err)
	}
	admin := newAdminServer(store, newGateManager(store), mgr, nil, nil)
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/server/test", nil)
	admin.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/server/test status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got ConnectionTestResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if !got.OK || got.Code != "ok" || got.HostKeyType != ssh.KeyAlgoED25519 || len(got.TestedPorts) != 1 {
		t.Fatalf("expected ok diagnostic with 1 tested port, got %+v", got)
	}

	// 7) Live tunnel holding testPort on the SAME (host, port, user) must be skipped instead of falsely reporting permitlisten_denied.
	srv.mu.Lock()
	srv.denyPorts[testPort] = true // Even if server would refuse duplicate bind, live listener is already proven!
	srv.mu.Unlock()
	mgr.mu.Lock()
	mgr.connected = true
	mgr.activeServer = store.Config().Server
	mgr.active["panel"] = &activeRouteHandle{route: Route{RemoteBind: "127.0.0.1", RemotePort: testPort}}
	mgr.mu.Unlock()
	resLive := mgr.TestConnection(ctx, store.Config().Server)
	if !resLive.OK || resLive.Code != "ok" || len(resLive.SkippedPorts) != 1 || len(resLive.TestedPorts) != 0 {
		t.Fatalf("expected ok with 1 skipped port on same live session, got %+v", resLive)
	}
	mgr.mu.Lock()
	mgr.connected = false
	mgr.activeServer = ServerConfig{}
	delete(mgr.active, "panel")
	mgr.mu.Unlock()
}

func TestHostAPIPluginsReadAndFallback(t *testing.T) {
	var mode atomic.Int32
	mockHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/plugins" {
			w.WriteHeader(404)
			return
		}
		if r.Header.Get("Authorization") != "Bearer tok-123" {
			w.WriteHeader(401)
			return
		}
		switch mode.Load() {
		case 0:
			writeJSON(w, 200, map[string]any{
				"plugins": []HostPlugin{
					{
						ID:              "home-dns",
						Name:            "家庭 DNS 增强",
						Kind:            "service",
						Running:         true,
						State:           "running",
						WebUIPath:       "/api/v1/rpkg-ui/home-dns/",
						ActiveAdminPort: 18053,
						LANPorts:        []string{"8053/tcp"},
					},
				},
			})
		case 1:
			w.WriteHeader(http.StatusNotFound)
		case 2:
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	defer mockHost.Close()

	client := newHostAPIClient(mockHost.URL, "tok-123")
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	mgr := newTunnelManager(store, newGateManager(store), nil, nil)
	admin := newAdminServer(store, newGateManager(store), mgr, client, nil)

	// 200 OK
	rec := httptest.NewRecorder()
	admin.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/plugins", nil))
	var okResp struct {
		OK        bool         `json:"ok"`
		Supported bool         `json:"supported"`
		Plugins   []HostPlugin `json:"plugins"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &okResp); err != nil {
		t.Fatal(err)
	}
	if !okResp.OK || !okResp.Supported || len(okResp.Plugins) != 1 || okResp.Plugins[0].ActiveAdminPort != 18053 {
		t.Fatalf("unexpected /api/plugins 200 response: %+v", okResp)
	}

	// 404 (2.1.x host) and 403 degrade gracefully.
	for _, m := range []int32{1, 2} {
		mode.Store(m)
		plugins, supported, err := client.FetchPlugins(context.Background())
		if err != nil || supported || len(plugins) != 0 {
			t.Fatalf("mode %d: expected graceful unsupported fallback, got plugins=%v supported=%v err=%v", m, plugins, supported, err)
		}
	}
}

func TestWildcardIngressValidationDemuxAndSecurity(t *testing.T) {
	// 1) Strict Host parsing.
	validHosts := map[string]string{
		"panel.home.example.com":     "panel.home.example.com",
		"PANEL.Home.Example.COM:443": "panel.home.example.com",
		"ha-1.example.com:8443":      "ha-1.example.com",
	}
	for in, want := range validHosts {
		got, ok := parseIngressHost(in)
		if !ok || got != want {
			t.Fatalf("parseIngressHost(%q) = (%q, %v), want (%q, true)", in, got, ok, want)
		}
	}
	invalidHosts := []string{
		"",
		"   ",
		"localhost",
		"127.0.0.1",
		"192.168.5.1:8080",
		"[::1]:9099",
		"::1",
		"panel.home.example.com.",
		".panel.home.example.com",
		"panel..home.example.com",
		"panel.home.example.com/../../etc/passwd",
		"panel.home.example.com@evil.com",
		"panel.home.example.com:99999",
		"panel.home.example.com:abc",
		"*.home.example.com",
		"panel%2e.home.example.com",
	}
	for _, bad := range invalidHosts {
		if got, ok := parseIngressHost(bad); ok {
			t.Fatalf("parseIngressHost(%q) unexpectedly succeeded: %q", bad, got)
		}
	}

	// 2) Store validation & port conflict checks (both directions).
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.UpdateWildcard(WildcardConfig{Enabled: true, RemotePort: 19443}); err == nil {
		t.Fatal("expected missing base_domain error")
	}
	if _, err := store.UpdateWildcard(WildcardConfig{Enabled: true, BaseDomain: "192.168.5.1", RemotePort: 19443}); err == nil {
		t.Fatal("expected IP base_domain error")
	}
	if _, err := store.UpdateWildcard(WildcardConfig{Enabled: true, BaseDomain: "home.example.com", RemoteBind: "0.0.0.0", RemotePort: 19443}); err == nil {
		t.Fatal("expected 0.0.0.0 wildcard bind rejection")
	}
	// Port conflict with seeded route 19099.
	if _, err := store.UpdateWildcard(WildcardConfig{Enabled: true, BaseDomain: "home.example.com", RemoteBind: "127.0.0.1", RemotePort: 19099}); err == nil {
		t.Fatal("expected port conflict with route 19099")
	}
	// Multi-label subdomain and duplicate subdomain rejected.
	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled: true, BaseDomain: "home.example.com", RemotePort: 19443,
		Services: []IngressService{{ID: "a", Name: "A", Subdomain: "a.b", Enabled: true, TargetHost: "127.0.0.1", TargetPort: 8080}},
	}); err == nil {
		t.Fatal("expected multi-label subdomain rejection")
	}
	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled: true, BaseDomain: "home.example.com", RemotePort: 19443,
		Services: []IngressService{
			{ID: "a", Name: "A", Subdomain: "nas", Enabled: true, TargetHost: "127.0.0.1", TargetPort: 5000},
			{ID: "b", Name: "B", Subdomain: "nas", Enabled: true, TargetHost: "127.0.0.1", TargetPort: 5001},
		},
	}); err == nil {
		t.Fatal("expected duplicate subdomain rejection")
	}

	// 3) Host-demuxing proxy + BlockMCP traversal + Gate + WebSocket + SSE!
	panelBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/sse" {
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			_, _ = io.WriteString(w, "data: ping\n\n")
			fl.Flush()
			return
		}
		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj := w.(http.Hijacker)
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			line, _ := rw.ReadString('\n')
			_, _ = rw.WriteString("WS:" + line)
			_ = rw.Flush()
			return
		}
		_, _ = io.WriteString(w, "PANEL:"+r.URL.Path)
	}))
	defer panelBackend.Close()
	pu, _ := url.Parse(panelBackend.URL)
	pHost, pPortStr, _ := net.SplitHostPort(pu.Host)
	pPort, _ := strconv.Atoi(pPortStr)

	appBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "APP:"+r.URL.Path)
	}))
	defer appBackend.Close()
	au, _ := url.Parse(appBackend.URL)
	aHost, aPortStr, _ := net.SplitHostPort(au.Host)
	aPort, _ := strconv.Atoi(aPortStr)

	if _, _, err := store.UpdateGate(GateSettings{Enabled: true, Mode: "totp", SessionHours: 12}, ""); err != nil {
		t.Fatal(err)
	}
	gate := newGateManager(store)

	wc := WildcardConfig{
		Enabled:    true,
		BaseDomain: "*.home.example.com",
		RemoteBind: "127.0.0.1",
		RemotePort: 19443,
		Services: []IngressService{
			{ID: "panel", Name: "Panel", Subdomain: "panel", Enabled: true, TargetScheme: "http", TargetHost: pHost, TargetPort: pPort, BlockMCP: true, RequireGate: false},
			{ID: "gated", Name: "Gated", Subdomain: "gated", Enabled: true, TargetScheme: "http", TargetHost: aHost, TargetPort: aPort, RequireGate: true},
			{ID: "off", Name: "Disabled", Subdomain: "off", Enabled: false, TargetScheme: "http", TargetHost: aHost, TargetPort: aPort},
		},
	}
	cfg, err := store.UpdateWildcard(wc)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Wildcard.BaseDomain != "home.example.com" {
		t.Fatalf("expected base_domain normalized to home.example.com, got %q", cfg.Wildcard.BaseDomain)
	}

	var totalReqs atomic.Int64
	countersMap := map[string]*routeCounters{}
	h := buildWildcardHTTPHandler(cfg.Wildcard, store, gate, nil, func(id string) *routeCounters {
		c := &routeCounters{}
		countersMap[id] = c
		return c
	}, &totalReqs)

	// Exact match succeeds.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://panel.home.example.com/ok", nil)
	req.Host = "PANEL.HOME.EXAMPLE.COM:443"
	h.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "PANEL:/ok" {
		t.Fatalf("panel match failed: code=%d body=%q", rec.Code, rec.Body.String())
	}

	// Unknown, disabled, bare base domain, nested subdomain, and IP literal all return 404.
	for _, host := range []string{"secret.home.example.com", "off.home.example.com", "home.example.com", "a.b.home.example.com", "127.0.0.1:19443"} {
		r404 := httptest.NewRecorder()
		q := httptest.NewRequest(http.MethodGet, "http://"+host+"/", nil)
		q.Host = host
		h.ServeHTTP(r404, q)
		if r404.Code != http.StatusNotFound {
			t.Fatalf("host %q expected 404, got %d", host, r404.Code)
		}
	}

	// BlockMCP blocks direct, .. traversal, and percent-encoded variants.
	for _, p := range []string{"/api/v1/mcp", "/api/v1/ha/state", "/api/v1/x/../mcp", "/api/v1/x/%2e%2e/mcp", "/api/v1/m%63p"} {
		r403 := httptest.NewRecorder()
		q := httptest.NewRequest(http.MethodGet, "https://panel.home.example.com"+p, nil)
		q.Host = "panel.home.example.com"
		h.ServeHTTP(r403, q)
		if r403.Code != http.StatusForbidden {
			t.Fatalf("path %q expected 403, got %d", p, r403.Code)
		}
	}

	// Optional Gate protects gated.<base_domain>.
	rGate := httptest.NewRecorder()
	qGate := httptest.NewRequest(http.MethodGet, "https://gated.home.example.com/api", nil)
	qGate.Host = "gated.home.example.com"
	h.ServeHTTP(rGate, qGate)
	if rGate.Code != http.StatusUnauthorized {
		t.Fatalf("gated service expected 401, got %d", rGate.Code)
	}

	// SSE streaming works.
	rSSE := httptest.NewRecorder()
	qSSE := httptest.NewRequest(http.MethodGet, "https://panel.home.example.com/sse", nil)
	qSSE.Host = "panel.home.example.com"
	h.ServeHTTP(rSSE, qSSE)
	if rSSE.Code != 200 || !strings.Contains(rSSE.Body.String(), "data: ping") {
		t.Fatalf("SSE failed: code=%d body=%q", rSSE.Code, rSSE.Body.String())
	}

	// WebSocket hijack works.
	wsSrv := httptest.NewServer(h)
	defer wsSrv.Close()
	wsu, _ := url.Parse(wsSrv.URL)
	conn, err := net.DialTimeout("tcp", wsu.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: panel.home.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "wildcard-ws\n")
	echo, err := br.ReadString('\n')
	if err != nil || echo != "WS:wildcard-ws\n" {
		t.Fatalf("unexpected WS echo %q err=%v", echo, err)
	}
}

func TestEndToEndWildcardSSHTunnelAndGuides(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range store.Config().Routes {
		_, _ = store.DeleteRoute(r.ID)
	}

	sshSrv := startMultiKeySSHServer(t, store.KeyPair().Signer.PublicKey())
	sshHost, sshPort := sshSrv.addr()
	wcPort := freeTCPPort(t)

	beA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SVC-A:"+r.Host)
	}))
	defer beA.Close()
	ua, _ := url.Parse(beA.URL)
	ha, paStr, _ := net.SplitHostPort(ua.Host)
	pa, _ := strconv.Atoi(paStr)

	beB := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "SVC-B:"+r.Host)
	}))
	defer beB.Close()
	ub, _ := url.Parse(beB.URL)
	hb, pbStr, _ := net.SplitHostPort(ub.Host)
	pb, _ := strconv.Atoi(pbStr)

	en := true
	if _, err := store.UpdateServer(&en, ServerConfig{
		Host: sshHost, Port: sshPort, User: "zte-tunnel",
		HostKeySHA256: sshSrv.ed25519FP, HostKeyType: ssh.KeyAlgoED25519,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr := newTunnelManager(store, newGateManager(store), nil, nil)
	mgr.Start(ctx)
	defer mgr.Stop()

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !mgr.Snapshot(false).Connected {
		time.Sleep(30 * time.Millisecond)
	}
	if !mgr.Snapshot(false).Connected {
		t.Fatal("SSH tunnel did not connect")
	}
	sshSrv.mu.Lock()
	connsBefore := sshSrv.connCount
	sshSrv.mu.Unlock()

	// Hot-enable wildcard single-port ingress via PUT /api/ingress!
	admin := newAdminServer(store, newGateManager(store), mgr, nil, nil)
	body := fmt.Sprintf(`{
		"enabled": true,
		"base_domain": "home.example.com",
		"remote_bind": "127.0.0.1",
		"remote_port": %d,
		"services": [
			{"id":"svc-a","name":"SvcA","subdomain":"a","enabled":true,"target_scheme":"http","target_host":%q,"target_port":%d},
			{"id":"svc-b","name":"SvcB","subdomain":"b","enabled":true,"target_scheme":"http","target_host":%q,"target_port":%d}
		]
	}`, wcPort, ha, pa, hb, pb)
	rec := httptest.NewRecorder()
	admin.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/api/ingress", strings.NewReader(body)))
	if rec.Code != 200 {
		t.Fatalf("PUT /api/ingress status=%d body=%s", rec.Code, rec.Body.String())
	}

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) && !mgr.Snapshot(false).Wildcard.Listening {
		time.Sleep(30 * time.Millisecond)
	}
	if snap := mgr.Snapshot(false); !snap.Wildcard.Listening {
		t.Fatalf("wildcard listener did not come up: %+v", snap.Wildcard)
	}

	sshSrv.mu.Lock()
	connsAfter := sshSrv.connCount
	sshSrv.mu.Unlock()
	if connsAfter != connsBefore {
		t.Fatalf("PUT /api/ingress dropped SSH connection: before=%d after=%d", connsBefore, connsAfter)
	}

	client := &http.Client{Timeout: 5 * time.Second}
	for _, tc := range []struct {
		host string
		code int
		want string
	}{
		{"a.home.example.com", 200, "SVC-A:a.home.example.com"},
		{"b.home.example.com", 200, "SVC-B:b.home.example.com"},
		{"unknown.home.example.com", 404, ""},
	} {
		q, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/", wcPort), nil)
		q.Host = tc.host
		resp, err := client.Do(q)
		if err != nil {
			t.Fatalf("request to %s failed: %v", tc.host, err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != tc.code {
			t.Fatalf("%s status=%d want=%d", tc.host, resp.StatusCode, tc.code)
		}
		if tc.want != "" && string(b) != tc.want {
			t.Fatalf("%s body=%q want=%q", tc.host, string(b), tc.want)
		}
	}

	// Verify authorized_keys & guide configs include wildcard port & *.home.example.com!
	guides := buildGuideBundle(store.Config(), store.KeyPair().PublicKey, time.Now())
	wantPermit := fmt.Sprintf(`permitlisten="127.0.0.1:%d"`, wcPort)
	if !strings.Contains(guides.AuthorizedKeysLine, wantPermit) {
		t.Fatalf("authorized_keys missing wildcard permitlisten: %q", guides.AuthorizedKeysLine)
	}
	if !strings.Contains(guides.CloudflaredYAML, `hostname: "*.home.example.com"`) ||
		!strings.Contains(guides.Caddyfile, "*.home.example.com {") ||
		!strings.Contains(guides.NginxConf, "server_name *.home.example.com;") ||
		!strings.Contains(guides.SSHJumpConfig, fmt.Sprintf("127.0.0.1:%d:127.0.0.1:%d", wcPort, wcPort)) {
		t.Fatalf("guides missing wildcard single-port snippets: %+v", guides)
	}
}

func TestTOTPQRHiddenCSSAndCSPHygiene(t *testing.T) {
	cssBytes, err := embeddedWeb.ReadFile("web/style.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(cssBytes)
	if !strings.Contains(css, "[hidden]") || !strings.Contains(css, "display: none !important") {
		t.Fatalf("style.css missing [hidden] { display: none !important; } fix")
	}

	htmlBytes, err := embeddedWeb.ReadFile("web/index.html")
	if err != nil {
		t.Fatal(err)
	}
	htmlStr := string(htmlBytes)
	lowerHTML := strings.ToLower(htmlStr)
	if !strings.Contains(htmlStr, `id="totp-box" class="inset st-qr-layout" hidden`) {
		t.Fatalf("index.html #totp-box must start hidden")
	}
	if strings.Contains(lowerHTML, `id="totp-qr-img" src=`) || strings.Contains(lowerHTML, `src=""`) {
		t.Fatalf("index.html must not expose empty src on totp-qr-img")
	}
	for _, bad := range []string{"onclick=", "onchange=", "onsubmit=", "javascript:"} {
		if strings.Contains(lowerHTML, bad) {
			t.Fatalf("index.html contains forbidden inline handler %q", bad)
		}
	}

	jsBytes, err := embeddedWeb.ReadFile("web/app.js")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(jsBytes), `totpImg.removeAttribute("src")`) {
		t.Fatalf("app.js must remove src attribute when totp is not configured")
	}
}

func TestAutoRetryUnboundRemotePortsAfterReboot(t *testing.T) {
	// Simulate router rebooting faster than VPS sshd releases the previous session's
	// forwarded ports: initial tcpip-forward fails with port-in-use, while one healthy
	// route succeeds immediately; once the stale ports are released, both the route and
	// wildcard ingress must auto-bind on the same SSH session without manual restart.
	healthyBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("healthy-ok"))
	}))
	defer healthyBackend.Close()
	_, healthyPortStr, _ := net.SplitHostPort(healthyBackend.Listener.Addr().String())
	healthyTargetPort, _ := strconv.Atoi(healthyPortStr)

	delayedBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("delayed-ok"))
	}))
	defer delayedBackend.Close()
	_, delayedPortStr, _ := net.SplitHostPort(delayedBackend.Listener.Addr().String())
	delayedTargetPort, _ := strconv.Atoi(delayedPortStr)

	// Pre-occupy two ports simulating zombie sshd sessions holding remote ports.
	blockerRoute, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	delayedRemotePort := blockerRoute.Addr().(*net.TCPAddr).Port

	blockerWC, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		blockerRoute.Close()
		t.Fatal(err)
	}
	wcRemotePort := blockerWC.Addr().(*net.TCPAddr).Port

	healthyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		blockerRoute.Close()
		blockerWC.Close()
		t.Fatal(err)
	}
	healthyRemotePort := healthyLn.Addr().(*net.TCPAddr).Port
	_ = healthyLn.Close()

	dir := t.TempDir()
	store, err := newStore(dir, "127.0.0.1", nil)
	if err != nil {
		blockerRoute.Close()
		blockerWC.Close()
		t.Fatal(err)
	}
	sshSrv := startMultiKeySSHServer(t, store.KeyPair().Signer.PublicKey())
	host, sshPort := sshSrv.addr()

	en := true
	if _, err := store.UpdateServer(&en, ServerConfig{
		Host:             host,
		Port:             sshPort,
		User:             "tunnel",
		HostKeySHA256:    sshSrv.ed25519FP,
		HostKeyType:      ssh.KeyAlgoED25519,
		KeepaliveSec:     20,
		KeepaliveMaxMiss: 3,
	}); err != nil {
		blockerRoute.Close()
		blockerWC.Close()
		t.Fatal(err)
	}
	for _, r := range []Route{
		{
			ID:         "r-healthy",
			Name:       "Healthy Route",
			Enabled:    true,
			Mode:       "http",
			RemoteBind: "127.0.0.1",
			RemotePort: healthyRemotePort,
			TargetHost: "127.0.0.1",
			TargetPort: healthyTargetPort,
		},
		{
			ID:         "r-delayed",
			Name:       "Delayed Route",
			Enabled:    true,
			Mode:       "http",
			RemoteBind: "127.0.0.1",
			RemotePort: delayedRemotePort,
			TargetHost: "127.0.0.1",
			TargetPort: delayedTargetPort,
		},
	} {
		if _, _, err := store.UpsertRoute(r, true); err != nil {
			blockerRoute.Close()
			blockerWC.Close()
			t.Fatal(err)
		}
	}
	if _, err := store.UpdateWildcard(WildcardConfig{
		Enabled:    true,
		BaseDomain: "home.example.com",
		RemoteBind: "127.0.0.1",
		RemotePort: wcRemotePort,
		Services: []IngressService{
			{
				ID:         "svc-panel",
				Subdomain:  "panel",
				Name:       "Panel",
				TargetHost: "127.0.0.1",
				TargetPort: delayedTargetPort,
				Enabled:    true,
			},
		},
	}); err != nil {
		blockerRoute.Close()
		blockerWC.Close()
		t.Fatal(err)
	}

	gate := newGateManager(store)
	changes := make(chan struct{}, 32)
	tm := newTunnelManager(store, gate, nil, func() {
		select {
		case changes <- struct{}{}:
		default:
		}
	})
	tm.listenRetryBase = 40 * time.Millisecond
	tm.listenRetryMax = 100 * time.Millisecond
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	tm.Start(ctx)
	defer tm.Stop()

	// 1) Wait until SSH is connected, healthy route is listening, and blocked ones report error.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := tm.Snapshot(false)
		var healthyUp, delayedErr bool
		for _, r := range st.Routes {
			if r.ID == "r-healthy" && r.Listening {
				healthyUp = true
			}
			if r.ID == "r-delayed" && !r.Listening && r.LastError != "" {
				delayedErr = true
			}
		}
		if st.Connected && healthyUp && delayedErr && !st.Wildcard.Listening && st.Wildcard.LastError != "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	st0 := tm.Snapshot(false)
	if !st0.Connected || st0.Wildcard.Listening || st0.Wildcard.LastError == "" {
		blockerRoute.Close()
		blockerWC.Close()
		t.Fatalf("unexpected initial status before port release: %+v", st0)
	}
	sshSrv.mu.Lock()
	connsBefore := sshSrv.connCount
	sshSrv.mu.Unlock()

	// 2) Release both zombie ports (simulating VPS sshd ClientAlive cleanup).
	_ = blockerRoute.Close()
	_ = blockerWC.Close()

	// 3) Both delayed route and wildcard ingress must self-heal without reconnecting SSH.
	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st := tm.Snapshot(false)
		var healthyUp, delayedUp bool
		for _, r := range st.Routes {
			if r.ID == "r-healthy" && r.Listening {
				healthyUp = true
			}
			if r.ID == "r-delayed" && r.Listening && r.LastError == "" {
				delayedUp = true
			}
		}
		if st.Connected && healthyUp && delayedUp && st.Wildcard.Listening && st.Wildcard.LastError == "" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	st1 := tm.Snapshot(false)
	var healthyUp, delayedUp bool
	for _, r := range st1.Routes {
		if r.ID == "r-healthy" && r.Listening {
			healthyUp = true
		}
		if r.ID == "r-delayed" && r.Listening && r.LastError == "" {
			delayedUp = true
		}
	}
	if !healthyUp || !delayedUp || !st1.Wildcard.Listening || st1.Wildcard.LastError != "" {
		t.Fatalf("ports failed to auto-rebind after release: %+v", st1)
	}
	sshSrv.mu.Lock()
	connsAfter := sshSrv.connCount
	sshSrv.mu.Unlock()
	if connsAfter != connsBefore {
		t.Fatalf("expected rebind on existing SSH session (conns %d -> %d)", connsBefore, connsAfter)
	}

	// 4) Verify all three forwarded endpoints actually serve traffic!
	httpClient := &http.Client{Timeout: 3 * time.Second}
	for _, tc := range []struct {
		url  string
		host string
		want string
	}{
		{fmt.Sprintf("http://127.0.0.1:%d/", healthyRemotePort), "", "healthy-ok"},
		{fmt.Sprintf("http://127.0.0.1:%d/", delayedRemotePort), "", "delayed-ok"},
		{fmt.Sprintf("http://127.0.0.1:%d/", wcRemotePort), "panel.home.example.com", "delayed-ok"},
	} {
		req, err := http.NewRequest("GET", tc.url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if tc.host != "" {
			req.Host = tc.host
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			t.Fatalf("GET %s failed: %v", tc.url, err)
		}
		body, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || string(body) != tc.want {
			t.Fatalf("GET %s -> %d %q, want 200 %q", tc.url, resp.StatusCode, string(body), tc.want)
		}
	}
}
