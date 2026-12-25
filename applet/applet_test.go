package applet

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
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
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// ---- In-process OpenSSH-compatible test server supporting tcpip-forward ----

type testSSHServer struct {
	ln          net.Listener
	hostKey     ssh.Signer
	hostFP      string
	allowedPub  ssh.PublicKey
	mu          sync.Mutex
	forwarded   map[string]net.Listener
	keepalives  int
	rejectAuth  bool
	connCount   int
	closedConns int
	wg          sync.WaitGroup
}

func startTestSSHServer(t *testing.T, allowedPub ssh.PublicKey) *testSSHServer {
	t.Helper()
	_, hostPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(hostPriv)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &testSSHServer{
		ln:         ln,
		hostKey:    signer,
		hostFP:     ssh.FingerprintSHA256(signer.PublicKey()),
		allowedPub: allowedPub,
		forwarded:  make(map[string]net.Listener),
	}
	srv.wg.Add(1)
	go srv.serve()
	t.Cleanup(func() { srv.close() })
	return srv
}

func (s *testSSHServer) addr() (string, int) {
	h, pStr, _ := net.SplitHostPort(s.ln.Addr().String())
	var p int
	_, _ = fmt.Sscanf(pStr, "%d", &p)
	return h, p
}

func (s *testSSHServer) close() {
	_ = s.ln.Close()
	s.mu.Lock()
	for k, l := range s.forwarded {
		_ = l.Close()
		delete(s.forwarded, k)
	}
	s.mu.Unlock()
	s.wg.Wait()
}

func (s *testSSHServer) serve() {
	defer s.wg.Done()
	cfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			s.mu.Lock()
			reject := s.rejectAuth
			allowed := s.allowedPub
			s.mu.Unlock()
			if reject {
				return nil, fmt.Errorf("rejected")
			}
			if allowed == nil || bytes.Equal(key.Marshal(), allowed.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("unknown public key")
		},
	}
	cfg.AddHostKey(s.hostKey)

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
			defer func() {
				s.mu.Lock()
				s.closedConns++
				s.mu.Unlock()
				_ = sConn.Close()
			}()

			go func() {
				for nc := range chans {
					_ = nc.Reject(ssh.UnknownChannelType, "unsupported")
				}
			}()

			connForwards := map[string]net.Listener{}
			var cfMu sync.Mutex
			defer func() {
				cfMu.Lock()
				for k, l := range connForwards {
					_ = l.Close()
					delete(connForwards, k)
					s.mu.Lock()
					delete(s.forwarded, k)
					s.mu.Unlock()
				}
				cfMu.Unlock()
			}()

			for req := range reqs {
				switch req.Type {
				case "keepalive@openssh.com":
					s.mu.Lock()
					s.keepalives++
					s.mu.Unlock()
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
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
					bindAddr := fmt.Sprintf("%s:%d", p.Addr, p.Port)
					fln, err := net.Listen("tcp", bindAddr)
					if err != nil {
						if req.WantReply {
							_ = req.Reply(false, nil)
						}
						continue
					}
					actualPort := uint32(fln.Addr().(*net.TCPAddr).Port)
					cfMu.Lock()
					connForwards[bindAddr] = fln
					cfMu.Unlock()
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
							inConn, err := l.Accept()
							if err != nil {
								return
							}
							go func(ic net.Conn) {
								defer ic.Close()
								origHost, origPortStr, _ := net.SplitHostPort(ic.RemoteAddr().String())
								var origPort uint32
								_, _ = fmt.Sscanf(origPortStr, "%d", &origPort)
								payload := ssh.Marshal(struct {
									DestAddr   string
									DestPort   uint32
									OriginAddr string
									OriginPort uint32
								}{
									DestAddr:   bindHost,
									DestPort:   bindPort,
									OriginAddr: origHost,
									OriginPort: origPort,
								})
								ch, chReqs, err := sConn.OpenChannel("forwarded-tcpip", payload)
								if err != nil {
									return
								}
								defer ch.Close()
								go ssh.DiscardRequests(chReqs)
								done := make(chan struct{}, 2)
								go func() { _, _ = io.Copy(ch, ic); _ = ch.CloseWrite(); done <- struct{}{} }()
								go func() { _, _ = io.Copy(ic, ch); done <- struct{}{} }()
								<-done
								<-done
							}(inConn)
						}
					}(p.Addr, actualPort, fln)

				case "cancel-tcpip-forward":
					var p struct {
						Addr string
						Port uint32
					}
					if err := ssh.Unmarshal(req.Payload, &p); err == nil {
						key := fmt.Sprintf("%s:%d", p.Addr, p.Port)
						cfMu.Lock()
						if l, ok := connForwards[key]; ok {
							_ = l.Close()
							delete(connForwards, key)
						}
						cfMu.Unlock()
						s.mu.Lock()
						delete(s.forwarded, key)
						s.mu.Unlock()
					}
					if req.WantReply {
						_ = req.Reply(true, nil)
					}
				default:
					if req.WantReply {
						_ = req.Reply(false, nil)
					}
				}
			}
		}(raw)
	}
}

func freeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	if port < 1024 {
		t.Fatalf("unexpected ephemeral port %d", port)
	}
	return port
}

// ---- 1. Store, validation, flash floor & TTL expiry tests ----

func TestStoreValidationAndTTL(t *testing.T) {
	dir := t.TempDir()
	store, err := newStore(dir, "192.168.5.1", nil)
	if err != nil {
		t.Fatalf("newStore: %v", err)
	}

	// Default routes seeded.
	cfg := store.Config()
	if len(cfg.Routes) != 3 {
		t.Fatalf("expected 3 default routes, got %d", len(cfg.Routes))
	}
	// Keypair generated with strict 0600 mode.
	fi, err := os.Stat(filepath.Join(dir, privateKeyFile))
	if err != nil {
		t.Fatalf("stat private key: %v", err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("private key mode = %o, want 0600", fi.Mode().Perm())
	}

	// Must refuse enabling without pinned HostKey fingerprint.
	en := true
	if _, err := store.UpdateServer(&en, ServerConfig{
		Host: "vps.example.com", Port: 22, User: "zte-tunnel",
	}); err == nil {
		t.Fatal("expected error enabling tunnel without pinned host key")
	}

	// Reject injection characters in host/user/domain.
	if _, err := store.UpdateServer(nil, ServerConfig{
		Host: "vps.example.com;rm -rf /", Port: 22, User: "zte-tunnel",
	}); err == nil {
		t.Fatal("expected injection host to be rejected")
	}
	if _, err := store.UpdateServer(nil, ServerConfig{
		Host: "vps.example.com", Port: 22, User: "bad user",
	}); err == nil {
		t.Fatal("expected invalid ssh user to be rejected")
	}

	// Reject 0.0.0.0 remote bind without explicit risk confirmation.
	_, _, err = store.UpsertRoute(Route{
		Name:       "Bad Public",
		Mode:       "tcp",
		RemoteBind: "0.0.0.0",
		RemotePort: 19900,
		TargetHost: "192.168.5.20",
		TargetPort: 22,
	}, true)
	if err == nil {
		t.Fatal("expected 0.0.0.0 without AllowPublicBind to be rejected")
	}

	// Accept 0.0.0.0 with explicit confirmation.
	_, saved, err := store.UpsertRoute(Route{
		Name:            "Explicit Public",
		Mode:            "tcp",
		RemoteBind:      "0.0.0.0",
		AllowPublicBind: true,
		RemotePort:      19900,
		TargetHost:      "192.168.5.20",
		TargetPort:      22,
	}, true)
	if err != nil {
		t.Fatalf("expected explicit 0.0.0.0 route to succeed: %v", err)
	}

	// TTL toggle + expiry.
	baseNow := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	if _, _, err := store.ToggleRoute(saved.ID, true, 30, baseNow); err != nil {
		t.Fatalf("ToggleRoute: %v", err)
	}
	_, expired, err := store.ExpireRoutes(baseNow.Add(15 * time.Minute))
	if err != nil || len(expired) != 0 {
		t.Fatalf("should not expire early: expired=%v err=%v", expired, err)
	}
	_, expired, err = store.ExpireRoutes(baseNow.Add(31 * time.Minute))
	if err != nil || len(expired) != 1 || expired[0].ID != saved.ID {
		t.Fatalf("expected route %s to expire, got %v err=%v", saved.ID, expired, err)
	}

	// Flash floor protection (< 2.5 MiB).
	lowStore, err := newStore(t.TempDir(), "192.168.5.1", func(string) (uint64, error) {
		return minFreeFlash - 1, nil
	})
	if err == nil || lowStore != nil {
		t.Fatal("expected newStore to fail when free flash < 2.5 MiB")
	}
}

// ---- 2. Gate (TOTP + scrypt password + cookie isolation + rate limit) ----

func TestGateAuthCookieIsolationAndRateLimit(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := newGateManager(store)
	fixedNow := time.Date(2026, 12, 25, 12, 0, 0, 0, time.UTC)
	gate.now = func() time.Time { return fixedNow }

	secret, uri, err := store.ResetTOTPSecret()
	if err != nil || secret == "" || !strings.HasPrefix(uri, "otpauth://totp/") {
		t.Fatalf("ResetTOTPSecret: secret=%q uri=%q err=%v", secret, uri, err)
	}
	pngBytes, err := renderTOTPQRPNG(uri)
	if err != nil || len(pngBytes) < 100 || !bytes.HasPrefix(pngBytes, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("renderTOTPQRPNG invalid: len=%d err=%v", len(pngBytes), err)
	}

	if _, _, err := store.UpdateGate(GateSettings{
		Enabled:      true,
		Mode:         "both",
		SessionHours: 12,
		TOTPIssuer:   "ZTEPlus Test",
	}, "SuperSecret#2026"); err != nil {
		t.Fatalf("UpdateGate: %v", err)
	}

	var gotBackendCookie string
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotBackendCookie = r.Header.Get("Cookie")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("BACKEND_OK"))
	})
	protected := gate.Wrap("测试服务", true, backend)

	// Unauthenticated HTML browser request -> 302 redirect to login.
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/dashboard?a=1", nil)
	req.Header.Set("Accept", "text/html")
	req.Header.Set("X-Forwarded-Proto", "https")
	protected.ServeHTTP(rec, req)
	if rec.Code != http.StatusFound || !strings.HasPrefix(rec.Header().Get("Location"), gatePathPrefix+"/login?next=") {
		t.Fatalf("expected 302 redirect to gate login, got %d loc=%q", rec.Code, rec.Header().Get("Location"))
	}

	// Unauthenticated API request -> 401 JSON.
	recAPI := httptest.NewRecorder()
	reqAPI := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/v1/status", nil)
	reqAPI.Header.Set("Accept", "application/json")
	protected.ServeHTTP(recAPI, reqAPI)
	if recAPI.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 for unauth API, got %d", recAPI.Code)
	}

	// Fetch login page & extract CSRF token.
	recLogin := httptest.NewRecorder()
	protected.ServeHTTP(recLogin, httptest.NewRequest(http.MethodGet, gatePathPrefix+"/login?next=//evil.example", nil))
	if recLogin.Code != http.StatusOK {
		t.Fatalf("login page status=%d", recLogin.Code)
	}
	csrfRE := regexp.MustCompile(`name="csrf" value="([^"]+)"`)
	m := csrfRE.FindStringSubmatch(recLogin.Body.String())
	if len(m) != 2 {
		t.Fatalf("missing csrf token in login page")
	}
	csrf := m[1]

	// Valid TOTP + Password login (open redirect //evil.example must sanitize to "/").
	code, err := computeTOTP(secret, fixedNow.Unix()/totpPeriodSec)
	if err != nil {
		t.Fatal(err)
	}
	form := url.Values{
		"csrf":     {csrf},
		"next":     {"//evil.example/steal"},
		"password": {"SuperSecret#2026"},
		"totp":     {code},
	}
	recPost := httptest.NewRecorder()
	postReq := httptest.NewRequest(http.MethodPost, gatePathPrefix+"/login", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("X-Forwarded-Proto", "https")
	protected.ServeHTTP(recPost, postReq)
	if recPost.Code != http.StatusSeeOther || recPost.Header().Get("Location") != "/" {
		t.Fatalf("login post status=%d loc=%q body=%s", recPost.Code, recPost.Header().Get("Location"), recPost.Body.String())
	}
	cookies := recPost.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != gateCookieName || !cookies[0].HttpOnly || !cookies[0].Secure {
		t.Fatalf("unexpected gate cookie: %+v", cookies)
	}

	// Replay same TOTP code in same step must fail!
	recReplay := httptest.NewRecorder()
	replayReq := httptest.NewRequest(http.MethodPost, gatePathPrefix+"/login", strings.NewReader(form.Encode()))
	replayReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	protected.ServeHTTP(recReplay, replayReq)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("expected TOTP replay to be rejected (401), got %d", recReplay.Code)
	}

	// Authenticated request passes through and strips ONLY gate cookie while preserving backend cookie.
	recPass := httptest.NewRecorder()
	passReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/home", nil)
	passReq.Header.Set("Cookie", "zteplus_session=keepme; "+cookies[0].Name+"="+cookies[0].Value+"; theme=dark")
	protected.ServeHTTP(recPass, passReq)
	if recPass.Code != http.StatusOK || recPass.Body.String() != "BACKEND_OK" {
		t.Fatalf("expected proxied 200, got %d %q", recPass.Code, recPass.Body.String())
	}
	if strings.Contains(gotBackendCookie, gateCookieName) || !strings.Contains(gotBackendCookie, "zteplus_session=keepme") {
		t.Fatalf("backend cookie leak or clobber: %q", gotBackendCookie)
	}

	// Revoking sessions immediately rejects old cookie.
	if err := store.RevokeGateSessions(); err != nil {
		t.Fatal(err)
	}
	recRevoked := httptest.NewRecorder()
	revReq := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/test", nil)
	revReq.Header.Set("Cookie", cookies[0].Name+"="+cookies[0].Value)
	protected.ServeHTTP(recRevoked, revReq)
	if recRevoked.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 after session revoke, got %d", recRevoked.Code)
	}

	// Rate limit kicks in after gateMaxFailures bad attempts.
	for i := 0; i < gateMaxFailures; i++ {
		badForm := url.Values{"csrf": {csrf}, "password": {"wrong"}, "totp": {"000000"}}
		r := httptest.NewRecorder()
		reqBad := httptest.NewRequest(http.MethodPost, gatePathPrefix+"/login", strings.NewReader(badForm.Encode()))
		reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqBad.RemoteAddr = "203.0.113.5:12345"
		// Refresh csrf because RevokeGateSessions rotated CookieKeyHex.
		freshCSRF, _ := gate.signToken(store.Secrets().CookieKeyHex, "csrf", fixedNow.Add(10*time.Minute).Unix())
		badForm.Set("csrf", freshCSRF)
		reqBad = httptest.NewRequest(http.MethodPost, gatePathPrefix+"/login", strings.NewReader(badForm.Encode()))
		reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqBad.RemoteAddr = "203.0.113.5:12345"
		protected.ServeHTTP(r, reqBad)
	}
	freshCSRF, _ := gate.signToken(store.Secrets().CookieKeyHex, "csrf", fixedNow.Add(10*time.Minute).Unix())
	lockedForm := url.Values{"csrf": {freshCSRF}, "password": {"SuperSecret#2026"}, "totp": {"000000"}}
	rLocked := httptest.NewRecorder()
	reqLocked := httptest.NewRequest(http.MethodPost, gatePathPrefix+"/login", strings.NewReader(lockedForm.Encode()))
	reqLocked.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqLocked.RemoteAddr = "203.0.113.5:12345"
	protected.ServeHTTP(rLocked, reqLocked)
	if rLocked.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 rate limit, got %d", rLocked.Code)
	}
}

// ---- 3. Proxy behavior: ZTEPlus Host/BlockMCP, Stock :80 rewrite, WebSocket ----

func TestProxyZTEPlusStockAndWebSocket(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}

	// Backend recording headers + testing redirect + cookie + WebSocket upgrade.
	var lastHost, lastOrigin, lastReferer string
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		lastHost = r.Host
		lastOrigin = r.Header.Get("Origin")
		lastReferer = r.Header.Get("Referer")

		if strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			hj, ok := w.(http.Hijacker)
			if !ok {
				http.Error(w, "no hijack", 500)
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
			_ = rw.Flush()
			line, _ := rw.ReadString('\n')
			_, _ = rw.WriteString("ECHO:" + line)
			_ = rw.Flush()
			return
		}
		if r.URL.Path == "/redir" {
			w.Header().Set("Location", "http://"+r.Host+"/after-login")
			w.Header().Set("Set-Cookie", "SID=abc123; Path=/; Domain="+strings.Split(r.Host, ":")[0])
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Set-Cookie", "zteplus_session=xyz; Path=/; HttpOnly")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("OK:" + r.URL.Path))
	}))
	defer backend.Close()
	bu, _ := url.Parse(backend.URL)
	bHost, bPortStr, _ := net.SplitHostPort(bu.Host)
	var bPort int
	_, _ = fmt.Sscanf(bPortStr, "%d", &bPort)

	// A) ZTEPlus route: preserve external Host, block MCP/HA, upgrade Cookie Secure on HTTPS.
	zteCounters := &routeCounters{}
	zteHandler := buildRouteHTTPHandler(Route{
		ID:           "zteplus-panel",
		Name:         "ZTEPlus",
		Mode:         "http",
		TargetScheme: "http",
		TargetHost:   bHost,
		TargetPort:   bPort,
		RewriteHost:  false,
		BlockMCP:     true,
	}, store, nil, zteCounters)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "https://panel.example.com/api/v1/status", nil)
	req.Host = "panel.example.com"
	req.Header.Set("X-Forwarded-Proto", "https")
	zteHandler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || lastHost != "panel.example.com" {
		t.Fatalf("zteplus proxy status=%d lastHost=%q", rec.Code, lastHost)
	}
	if !strings.Contains(rec.Header().Get("Set-Cookie"), "Secure") {
		t.Fatalf("expected Secure cookie upgrade over HTTPS, got %q", rec.Header().Get("Set-Cookie"))
	}

	// BlockMCP blocks /api/v1/mcp and /api/v1/ha/state and traversal variants.
	for _, blocked := range []string{"/api/v1/mcp", "/api/v1/mcp/sse", "/api/v1/ha/state", "/api/v1/foo/../mcp"} {
		rBlocked := httptest.NewRecorder()
		zteHandler.ServeHTTP(rBlocked, httptest.NewRequest(http.MethodPost, "https://panel.example.com"+blocked, nil))
		if rBlocked.Code != http.StatusForbidden {
			t.Fatalf("expected 403 for %s, got %d", blocked, rBlocked.Code)
		}
	}

	// B) Stock Web UI route: RewriteHost=true rewrites Host/Origin/Referer + Location + strips internal Domain.
	stockHandler := buildRouteHTTPHandler(Route{
		ID:           "stock-web",
		Name:         "Stock",
		Mode:         "http",
		TargetScheme: "http",
		TargetHost:   bHost,
		TargetPort:   bPort,
		RewriteHost:  true,
	}, store, nil, &routeCounters{})

	recStock := httptest.NewRecorder()
	reqStock := httptest.NewRequest(http.MethodGet, "https://stock.example.com/redir", nil)
	reqStock.Host = "stock.example.com"
	reqStock.Header.Set("Origin", "https://stock.example.com")
	reqStock.Header.Set("Referer", "https://stock.example.com/index.html")
	reqStock.Header.Set("X-Forwarded-Proto", "https")
	stockHandler.ServeHTTP(recStock, reqStock)

	wantTargetHost := fmt.Sprintf("%s:%d", bHost, bPort)
	if lastHost != wantTargetHost || lastOrigin != "http://"+wantTargetHost || lastReferer != "http://"+wantTargetHost+"/index.html" {
		t.Fatalf("stock rewrite mismatch: host=%q origin=%q referer=%q", lastHost, lastOrigin, lastReferer)
	}
	if loc := recStock.Header().Get("Location"); loc != "/after-login" {
		t.Fatalf("expected rewritten relative Location /after-login, got %q", loc)
	}
	if ck := recStock.Header().Get("Set-Cookie"); strings.Contains(ck, "Domain="+bHost) || !strings.Contains(ck, "Secure") {
		t.Fatalf("unexpected stock Set-Cookie: %q", ck)
	}

	// C) WebSocket upgrade pass-through over real proxy server.
	proxySrv := httptest.NewServer(zteHandler)
	defer proxySrv.Close()
	pu, _ := url.Parse(proxySrv.URL)
	conn, err := net.DialTimeout("tcp", pu.Host, 3*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: panel.example.com\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	statusLine, err := br.ReadString('\n')
	if err != nil || !strings.Contains(statusLine, "101") {
		t.Fatalf("expected 101 Switching Protocols, got %q err=%v", statusLine, err)
	}
	for {
		line, err := br.ReadString('\n')
		if err != nil || line == "\r\n" {
			break
		}
	}
	_, _ = io.WriteString(conn, "hello-ha\n")
	echoed, err := br.ReadString('\n')
	if err != nil || echoed != "ECHO:hello-ha\n" {
		t.Fatalf("expected WebSocket echo, got %q err=%v", echoed, err)
	}
}

// ---- 4. End-to-End SSH Tunnel (TOFU probe, HTTP + TCP, hot reconcile, HostKey mismatch) ----

func TestEndToEndSSHTunnelAndHotReconcile(t *testing.T) {
	store, err := newStore(t.TempDir(), "192.168.5.1", nil)
	if err != nil {
		t.Fatal(err)
	}
	sshSrv := startTestSSHServer(t, store.KeyPair().Signer.PublicKey())
	sshHost, sshPort := sshSrv.addr()

	// 1) TOFU probe returns exact server fingerprint without authenticating.
	probe, err := probeSSHHostKey(context.Background(), sshHost, sshPort)
	if err != nil {
		t.Fatalf("probeSSHHostKey: %v", err)
	}
	if probe.FingerprintSHA256 != sshSrv.hostFP {
		t.Fatalf("probe fingerprint = %q, want %q", probe.FingerprintSHA256, sshSrv.hostFP)
	}

	// 2) Local HTTP backend and local TCP echo backend (simulating router :9099 and :22).
	httpBackend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, "TUNNELED:%s:%s", r.Host, r.URL.Path)
	}))
	defer httpBackend.Close()
	hu, _ := url.Parse(httpBackend.URL)
	hHost, hPortStr, _ := net.SplitHostPort(hu.Host)
	var hPort int
	_, _ = fmt.Sscanf(hPortStr, "%d", &hPort)

	tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer tcpLn.Close()
	tcpTargetPort := tcpLn.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := tcpLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	remoteHTTPPort := freeTCPPort(t)
	remoteTCPPort := freeTCPPort(t)

	// Replace seeded routes with test HTTP route first.
	for _, r := range store.Config().Routes {
		_, _ = store.DeleteRoute(r.ID)
	}
	_, _, err = store.UpsertRoute(Route{
		ID:           "panel",
		Name:         "Panel",
		Enabled:      true,
		Mode:         "http",
		RemoteBind:   "127.0.0.1",
		RemotePort:   remoteHTTPPort,
		TargetScheme: "http",
		TargetHost:   hHost,
		TargetPort:   hPort,
		BlockMCP:     true,
	}, true)
	if err != nil {
		t.Fatal(err)
	}

	en := true
	if _, err := store.UpdateServer(&en, ServerConfig{
		Host:             sshHost,
		Port:             sshPort,
		User:             "zte-tunnel",
		HostKeySHA256:    probe.FingerprintSHA256,
		HostKeyType:      probe.KeyType,
		KeepaliveSec:     10,
		KeepaliveMaxMiss: 2,
	}); err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	mgr := newTunnelManager(store, newGateManager(store), nil, nil)
	mgr.Start(ctx)
	defer mgr.Stop()

	// Wait until tunnel connected & HTTP route listening.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		snap := mgr.Snapshot(false)
		if snap.Connected && snap.ActiveRoutes == 1 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if snap := mgr.Snapshot(false); !snap.Connected || snap.ActiveRoutes != 1 {
		t.Fatalf("tunnel did not connect: state=%s err=%q routes=%d", snap.State, snap.LastError, snap.ActiveRoutes)
	}

	// Verify HTTP request flows through SSH reverse tunnel to local HTTP backend!
	client := &http.Client{Timeout: 5 * time.Second}
	req, _ := http.NewRequest(http.MethodGet, fmt.Sprintf("http://127.0.0.1:%d/hello", remoteHTTPPort), nil)
	req.Host = "panel.example.com"
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("HTTP through tunnel failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "TUNNELED:panel.example.com:/hello" {
		t.Fatalf("unexpected tunneled HTTP body: %q", string(body))
	}

	// Hot reconcile: add TCP route without dropping the existing SSH connection!
	sshSrv.mu.Lock()
	connsBefore := sshSrv.connCount
	sshSrv.mu.Unlock()

	if _, _, err := store.UpsertRoute(Route{
		ID:         "ssh-dev",
		Name:       "SSH Dev",
		Enabled:    true,
		Mode:       "tcp",
		RemoteBind: "127.0.0.1",
		RemotePort: remoteTCPPort,
		TargetHost: "127.0.0.1",
		TargetPort: tcpTargetPort,
	}, true); err != nil {
		t.Fatal(err)
	}
	mgr.TriggerReconcile()

	deadline = time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if mgr.Snapshot(false).ActiveRoutes == 2 {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if snap := mgr.Snapshot(false); snap.ActiveRoutes != 2 {
		t.Fatalf("expected 2 active routes after hot reconcile, got %d", snap.ActiveRoutes)
	}

	sshSrv.mu.Lock()
	connsAfter := sshSrv.connCount
	sshSrv.mu.Unlock()
	if connsAfter != connsBefore {
		t.Fatalf("hot reconcile unexpectedly dropped SSH connection: before=%d after=%d", connsBefore, connsAfter)
	}

	// Verify TCP stream through SSH reverse tunnel!
	tc, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", remoteTCPPort), 3*time.Second)
	if err != nil {
		t.Fatalf("TCP through tunnel failed: %v", err)
	}
	_ = tc.SetDeadline(time.Now().Add(3 * time.Second))
	_, _ = tc.Write([]byte("PING-SSH-22"))
	if cw, ok := tc.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	gotTCP, _ := io.ReadAll(tc)
	_ = tc.Close()
	if string(gotTCP) != "PING-SSH-22" {
		t.Fatalf("unexpected tunneled TCP echo: %q", string(gotTCP))
	}

	// Verify HostKey mismatch is strictly rejected!
	if _, _, err := mgr.dialSSH(ctx, ServerConfig{
		Host:          sshHost,
		Port:          sshPort,
		User:          "zte-tunnel",
		HostKeySHA256: "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}, store.KeyPair().Signer); err == nil || !strings.Contains(err.Error(), "指纹不匹配") {
		t.Fatalf("expected HostKey mismatch error, got %v", err)
	}
}

// ---- 5. Host API Bridge, Unix Socket Admin Server, CLI & Guide Generator ----

func TestHostAPIAdminUnixSocketAndGuides(t *testing.T) {
	var (
		mu          sync.Mutex
		gotSummary  summaryPayload
		gotNotify   string
		sentSSEOnce bool
	)
	mockHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-host-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/v1/network":
			writeJSON(w, 200, map[string]any{"ok": true, "network": map[string]any{"lan_ip": "192.168.10.1"}})
		case "/v1/devices":
			writeJSON(w, 200, map[string]any{"ok": true, "devices": []LANDevice{
				{IP: "192.168.10.20", MAC: "00:11:22:33:44:55", Hostname: "nas", Alias: "客厅NAS", Online: true},
			}})
		case "/v1/summary":
			var p summaryPayload
			_ = json.NewDecoder(r.Body).Decode(&p)
			mu.Lock()
			gotSummary = p
			mu.Unlock()
			writeJSON(w, 200, map[string]any{"ok": true})
		case "/notify":
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			gotNotify = string(body)
			mu.Unlock()
			writeJSON(w, 200, map[string]any{"ok": true})
		case "/v1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			fl := w.(http.Flusher)
			_, _ = fmt.Fprint(w, ": connected\n\n")
			mu.Lock()
			send := !sentSSEOnce
			sentSSEOnce = true
			mu.Unlock()
			if send {
				_, _ = fmt.Fprint(w, "event: wan_ip_changed\ndata: {}\n\n")
			}
			fl.Flush()
			<-r.Context().Done()
		default:
			w.WriteHeader(404)
		}
	}))
	defer mockHost.Close()

	hostAPI := newHostAPIClient(mockHost.URL, "test-host-token")
	notifier := newHostNotifier(mockHost.URL+"/notify", "test-host-token", nil)

	lanIP, err := hostAPI.FetchLANIP(context.Background())
	if err != nil || lanIP != "192.168.10.1" {
		t.Fatalf("FetchLANIP = %q err=%v", lanIP, err)
	}
	devs, err := hostAPI.FetchDevices(context.Background())
	if err != nil || len(devs) != 1 || devs[0].Alias != "客厅NAS" {
		t.Fatalf("FetchDevices = %+v err=%v", devs, err)
	}
	notifier.Send(context.Background(), "标题", "内容", "info", "k")
	mu.Lock()
	if !strings.Contains(gotNotify, "标题") {
		mu.Unlock()
		t.Fatalf("notify not delivered: %q", gotNotify)
	}
	mu.Unlock()

	// Verify SSE event subscription fires callback.
	evCh := make(chan string, 2)
	sseCtx, sseCancel := context.WithCancel(context.Background())
	go hostAPI.SubscribeEvents(sseCtx, func(ev string, _ []byte) { evCh <- ev })
	select {
	case ev := <-evCh:
		if ev != "wan_ip_changed" {
			t.Fatalf("unexpected SSE event %q", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for SSE wan_ip_changed event")
	}
	sseCancel()

	// Start AdminServer over Unix Domain Socket!
	store, err := newStore(t.TempDir(), lanIP, nil)
	if err != nil {
		t.Fatal(err)
	}
	gate := newGateManager(store)
	mgr := newTunnelManager(store, gate, notifier, nil)
	sum := newSummaryReporter(hostAPI, func() summaryPayload {
		return buildRuntimeSummary(mgr.Snapshot(true))
	})
	sumCtx, sumCancel := context.WithCancel(context.Background())
	sum.start(sumCtx)
	defer func() {
		sumCancel()
		sum.stop()
	}()

	sockPath := filepath.Join(os.TempDir(), fmt.Sprintf("zte-st-%d.sock", time.Now().UnixNano()))
	ln, cleanupSock, err := bindAdminListener(sockPath, "")
	if err != nil {
		t.Fatalf("bindAdminListener unix: %v", err)
	}
	defer cleanupSock()

	admin := newAdminServer(store, gate, mgr, hostAPI, sum)
	srv := &http.Server{Handler: admin.Handler()}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	// CLI helpers over Unix socket.
	if err := runStatusCLI(sockPath, ""); err != nil {
		t.Fatalf("runStatusCLI unix: %v", err)
	}
	if err := runReconnectCLI(sockPath, ""); err != nil {
		t.Fatalf("runReconnectCLI unix: %v", err)
	}

	// Verify /api/health, /api/guides, /api/devices and static index.html over Unix socket.
	uClient, base := makeAdminClient(sockPath, "")
	for _, ep := range []string{"/api/health", "/api/status", "/api/devices", "/api/guides", "/"} {
		resp, err := uClient.Get(base + ep)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("GET %s: resp=%v err=%v", ep, resp, err)
		}
		if ep == "/api/guides" {
			var g GuideBundle
			_ = json.NewDecoder(resp.Body).Decode(&g)
			if !strings.HasPrefix(g.AuthorizedKeysLine, `restrict,port-forwarding,`) ||
				!strings.Contains(g.AuthorizedKeysLine, `permitlisten="127.0.0.1:19022"`) ||
				!strings.Contains(g.AuthorizedKeysLine, `permitlisten="127.0.0.1:19080"`) ||
				!strings.Contains(g.AuthorizedKeysLine, `permitlisten="127.0.0.1:19099"`) {
				t.Fatalf("unexpected authorized_keys line: %q", g.AuthorizedKeysLine)
			}
			if !strings.Contains(g.CloudflaredYAML, "service: http://127.0.0.1:19099") ||
				!strings.Contains(g.NginxConf, "proxy_set_header Host $host;") ||
				strings.Contains(g.SSHJumpConfig, "19022") {
				t.Fatalf("guide templates unexpected content: %+v", g)
			}
			// Enabling router-ssh should add ProxyJump config (M4 omits disabled routes).
			cfgWithSSH := store.Config()
			for i := range cfgWithSSH.Routes {
				if cfgWithSSH.Routes[i].ID == "router-ssh" {
					cfgWithSSH.Routes[i].Enabled = true
				}
			}
			gSSH := buildGuideBundle(cfgWithSSH, store.KeyPair().PublicKey, time.Now())
			if !strings.Contains(gSSH.SSHJumpConfig, "ProxyJump my-vps") {
				t.Fatalf("expected ProxyJump my-vps when router-ssh enabled: %s", gSSH.SSHJumpConfig)
			}
		}
		resp.Body.Close()
	}

	// Verify embedded index.html satisfies strict script-src 'self' CSP (zero inline script/handlers).
	indexBytes, err := embeddedWeb.ReadFile("web/index.html")
	if err != nil {
		t.Fatalf("read embedded index.html: %v", err)
	}
	indexStr := strings.ToLower(string(indexBytes))
	if strings.Contains(indexStr, "onclick=") || strings.Contains(indexStr, "onchange=") || strings.Contains(indexStr, "javascript:") {
		t.Fatalf("embedded index.html violates strict CSP with inline handlers")
	}

	// Verify Admin API CRUD (create route -> toggle TTL -> reset TOTP -> fetch QR PNG -> delete route).
	createResp, err := uClient.Post(base+"/api/routes", "application/json", strings.NewReader(`{
		"name":"Home Assistant","preset":"home_assistant","mode":"http","remote_bind":"127.0.0.1",
		"remote_port":18123,"target_scheme":"http","target_host":"192.168.10.20","target_port":8123,
		"subdomain":"ha","require_gate":true,"enabled":true,"ttl_minutes":30
	}`))
	if err != nil || createResp.StatusCode != 200 {
		t.Fatalf("POST /api/routes failed: resp=%v err=%v", createResp, err)
	}
	var created struct {
		OK    bool  `json:"ok"`
		Route Route `json:"route"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	createResp.Body.Close()
	if !created.OK || created.Route.ID == "" || created.Route.ExpiresAt == "" {
		t.Fatalf("unexpected create route response: %+v", created)
	}

	totpResp, err := uClient.Post(base+"/api/gate/totp/reset", "application/json", strings.NewReader(`{}`))
	if err != nil || totpResp.StatusCode != 200 {
		t.Fatalf("POST /api/gate/totp/reset failed: resp=%v err=%v", totpResp, err)
	}
	totpResp.Body.Close()

	qrResp, err := uClient.Get(base + "/api/gate/totp/qr")
	if err != nil || qrResp.StatusCode != 200 || qrResp.Header.Get("Content-Type") != "image/png" {
		t.Fatalf("GET /api/gate/totp/qr failed: resp=%v err=%v", qrResp, err)
	}
	qrBytes, _ := io.ReadAll(qrResp.Body)
	qrResp.Body.Close()
	if !bytes.HasPrefix(qrBytes, []byte{0x89, 'P', 'N', 'G'}) {
		t.Fatalf("QR endpoint did not return PNG")
	}

	delReq, _ := http.NewRequest(http.MethodDelete, base+"/api/routes/"+created.Route.ID, nil)
	delResp, err := uClient.Do(delReq)
	if err != nil || delResp.StatusCode != 200 {
		t.Fatalf("DELETE /api/routes/%s failed: resp=%v err=%v", created.Route.ID, delResp, err)
	}
	delResp.Body.Close()

	// Wait briefly for initial summary flush.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		ok := strings.Contains(gotSummary.Text, "SSH 穿透")
		mu.Unlock()
		if ok {
			break
		}
		time.Sleep(40 * time.Millisecond)
	}
	mu.Lock()
	if !strings.Contains(gotSummary.Text, "SSH 穿透") {
		mu.Unlock()
		t.Fatalf("summary was not posted to host API: %+v", gotSummary)
	}
	mu.Unlock()
}

// ---- 6. SSE wan_changed payload handling & cold-boot loopback DNS fallback ----

func TestSSEWANChangedAndReconnectHandling(t *testing.T) {
	sseBody := strings.Join([]string{
		": connected",
		"",
		"event: wan_changed",
		`data: {"iface":"ppp0","up":true}`,
		"",
		"event: wan_changed",
		`data: {"iface":"ppp0","up":false}`,
		"",
		"event: wan_changed",
		`data: {"type":"wan_changed","time":"2026-12-25T07:00:00Z","payload":{"iface":"ppp0","up":false}}`,
		"",
		"event: wan_changed",
		`data: {"type":"wan_changed","time":"2026-12-25T07:00:01Z","payload":{"iface":"ppp0","up":true}}`,
		"",
		"event: wan_changed",
		`data: {"iface":"ppp0",`,
		`data: "up":true}`,
		"",
		"event: wan_ip_changed",
		`data: {}`,
		"",
		"event: wan_reconnected",
		`data: {}`,
		"",
		"event: device_online",
		`data: {"ip":"192.168.5.10"}`,
		"",
		"",
	}, "\n")

	mockHost := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-sse-token" || r.URL.Path != "/v1/events" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = io.WriteString(w, sseBody)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
	}))
	defer mockHost.Close()

	type gotEvent struct {
		evType string
		data   string
		reconn bool
	}
	var (
		mu     sync.Mutex
		events []gotEvent
	)
	doneCh := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	hostAPI := newHostAPIClient(mockHost.URL, "test-sse-token")
	if err := hostAPI.readEventStream(ctx, func(evType string, data []byte) {
		reconn := handleHostEvent(evType, data, func() {})
		mu.Lock()
		events = append(events, gotEvent{evType: evType, data: string(data), reconn: reconn})
		if len(events) == 8 {
			close(doneCh)
		}
		mu.Unlock()
	}); err != nil {
		t.Fatalf("readEventStream: %v", err)
	}

	select {
	case <-doneCh:
	default:
		t.Fatalf("expected 8 SSE events, got %d: %+v", len(events), events)
	}

	want := []gotEvent{
		{evType: "wan_changed", data: `{"iface":"ppp0","up":true}`, reconn: true},
		{evType: "wan_changed", data: `{"iface":"ppp0","up":false}`, reconn: false},
		{evType: "wan_changed", data: `{"type":"wan_changed","time":"2026-12-25T07:00:00Z","payload":{"iface":"ppp0","up":false}}`, reconn: false},
		{evType: "wan_changed", data: `{"type":"wan_changed","time":"2026-12-25T07:00:01Z","payload":{"iface":"ppp0","up":true}}`, reconn: true},
		{evType: "wan_changed", data: "{\"iface\":\"ppp0\",\n\"up\":true}", reconn: true},
		{evType: "wan_ip_changed", data: `{}`, reconn: true},
		{evType: "wan_reconnected", data: `{}`, reconn: true},
		{evType: "device_online", data: `{"ip":"192.168.5.10"}`, reconn: false},
	}
	for i, w := range want {
		if events[i] != w {
			t.Fatalf("event[%d] = %+v, want %+v", i, events[i], w)
		}
	}
}

func startTestUDPResolver(t *testing.T, answers map[string]net.IP) (int, func() []string) {
	t.Helper()
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })

	var (
		mu      sync.Mutex
		queries []string
	)
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// Parse single DNS question QNAME.
			idx := 12
			var labels []string
			for idx < n {
				l := int(buf[idx])
				idx++
				if l == 0 {
					break
				}
				if idx+l > n {
					idx = n + 1
					break
				}
				labels = append(labels, string(buf[idx:idx+l]))
				idx += l
			}
			if idx+4 > n {
				continue
			}
			qname := strings.ToLower(strings.Join(labels, "."))
			qtype := binary.BigEndian.Uint16(buf[idx : idx+2])
			qEnd := idx + 4

			mu.Lock()
			queries = append(queries, fmt.Sprintf("%s:%d", qname, qtype))
			mu.Unlock()

			var resp []byte
			resp = append(resp, buf[0], buf[1]) // ID
			resp = append(resp, 0x81, 0x80)     // QR=1, RD=1, RA=1, NOERROR
			resp = append(resp, 0x00, 0x01)     // QDCOUNT=1
			ip, ok := answers[qname]
			if ok && qtype == 1 && ip.To4() != nil {
				resp = append(resp, 0x00, 0x01) // ANCOUNT=1
			} else {
				resp = append(resp, 0x00, 0x00) // ANCOUNT=0
			}
			resp = append(resp, 0x00, 0x00, 0x00, 0x00) // NSCOUNT=0, ARCOUNT=0
			resp = append(resp, buf[12:qEnd]...)
			if ok && qtype == 1 && ip.To4() != nil {
				resp = append(resp, 0xC0, 0x0C)             // NAME pointer to offset 12
				resp = append(resp, 0x00, 0x01, 0x00, 0x01) // TYPE=A, CLASS=IN
				resp = append(resp, 0x00, 0x00, 0x00, 0x3C) // TTL=60
				resp = append(resp, 0x00, 0x04)             // RDLENGTH=4
				resp = append(resp, ip.To4()...)
			}
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	return pc.LocalAddr().(*net.UDPAddr).Port, func() []string {
		mu.Lock()
		defer mu.Unlock()
		out := make([]string, len(queries))
		copy(out, queries)
		return out
	}
}

func TestDialTCPWithLoopbackDNSFallback(t *testing.T) {
	// Verify defaultLoopbackDNSPort parsing.
	t.Setenv("RPKG_DNS_PORT", "")
	if got := defaultLoopbackDNSPort(); got != 1054 {
		t.Fatalf("empty RPKG_DNS_PORT -> %d, want 1054", got)
	}
	t.Setenv("RPKG_DNS_PORT", "invalid")
	if got := defaultLoopbackDNSPort(); got != 1054 {
		t.Fatalf("invalid RPKG_DNS_PORT -> %d, want 1054", got)
	}

	// Local TCP echo target representing the remote VPS SSH endpoint.
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	targetPort := ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	const fakeHost = "vps.coldboot.test"
	dnsPort, getQueries := startTestUDPResolver(t, map[string]net.IP{
		fakeHost: net.ParseIP("127.0.0.1"),
	})
	t.Setenv("RPKG_DNS_PORT", strconv.Itoa(dnsPort))
	if got := defaultLoopbackDNSPort(); got != dnsPort {
		t.Fatalf("RPKG_DNS_PORT=%d -> %d", dnsPort, got)
	}

	origDial := primaryTCPDial
	t.Cleanup(func() { primaryTCPDial = origDial })
	primaryErr := errors.New("dial tcp: lookup vps.coldboot.test on [::1]:53: connection refused")
	primaryTCPDial = func(context.Context, string, string) (net.Conn, error) {
		return nil, primaryErr
	}

	// 1) Hostname falls back to loopback UDP DNS and connects to resolved IP.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := dialTCPWithLoopbackDNSFallback(ctx, net.JoinHostPort(fakeHost, strconv.Itoa(targetPort)))
	if err != nil {
		t.Fatalf("dialTCPWithLoopbackDNSFallback: %v", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("DNS-OK")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if cw, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = cw.CloseWrite()
	}
	echo, err := io.ReadAll(conn)
	if err != nil || string(echo) != "DNS-OK" {
		t.Fatalf("echo = %q err=%v", string(echo), err)
	}
	queries := getQueries()
	if len(queries) == 0 {
		t.Fatal("expected loopback DNS server to receive query")
	}
	sawA := false
	for _, q := range queries {
		if q == fakeHost+":1" {
			sawA = true
		}
	}
	if !sawA {
		t.Fatalf("expected A query for %s, got %v", fakeHost, queries)
	}

	// 2) Literal IP skips loopback DNS fallback and returns primaryErr directly.
	queriesBefore := len(getQueries())
	if _, err := dialTCPWithLoopbackDNSFallback(ctx, net.JoinHostPort("127.0.0.1", strconv.Itoa(targetPort))); !errors.Is(err, primaryErr) {
		t.Fatalf("literal IP err = %v, want %v", err, primaryErr)
	}
	if got := len(getQueries()); got != queriesBefore {
		t.Fatalf("literal IP unexpectedly queried loopback DNS: before=%d after=%d", queriesBefore, got)
	}

	// 3) Canceled context skips loopback DNS fallback and returns primaryErr directly.
	canceledCtx, cancelNow := context.WithCancel(context.Background())
	cancelNow()
	if _, err := dialTCPWithLoopbackDNSFallback(canceledCtx, net.JoinHostPort(fakeHost, strconv.Itoa(targetPort))); !errors.Is(err, primaryErr) {
		t.Fatalf("canceled ctx err = %v, want %v", err, primaryErr)
	}
	if got := len(getQueries()); got != queriesBefore {
		t.Fatalf("canceled ctx unexpectedly queried loopback DNS: before=%d after=%d", queriesBefore, got)
	}
}
