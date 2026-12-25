package applet

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
	"rsc.io/qr"
)

const (
	gateMaxFailures    = 5
	gateFailureWindow  = 5 * time.Minute
	gateLockoutDur     = 10 * time.Minute
	gateMaxRateEntries = 1024
	totpPeriodSec      = 30
	totpDigits         = 6
)

// GateManager enforces optional Zero-Trust HTTP authentication (TOTP / Password)
// in front of tunneled HTTP routes.
type GateManager struct {
	store *Store
	now   func() time.Time

	mu           sync.Mutex
	failures     map[string]*gateFailureState
	lastTOTPStep int64
}

type gateFailureState struct {
	count       int
	windowStart time.Time
	lockedUntil time.Time
}

func newGateManager(store *Store) *GateManager {
	return &GateManager{
		store:    store,
		now:      time.Now,
		failures: make(map[string]*gateFailureState),
	}
}

func generateTOTPSecret() (string, error) {
	raw := make([]byte, 20)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(raw), nil
}

func buildTOTPURI(issuer, account, secret string) string {
	issuer = strings.TrimSpace(issuer)
	if issuer == "" {
		issuer = "ZTEPlus Tunnel"
	}
	if account == "" {
		account = "admin"
	}
	label := url.PathEscape(issuer) + ":" + url.PathEscape(account)
	q := url.Values{}
	q.Set("secret", secret)
	q.Set("issuer", issuer)
	q.Set("algorithm", "SHA1")
	q.Set("digits", strconv.Itoa(totpDigits))
	q.Set("period", strconv.Itoa(totpPeriodSec))
	return "otpauth://totp/" + label + "?" + q.Encode()
}

func renderTOTPQRPNG(uri string) ([]byte, error) {
	code, err := qr.Encode(uri, qr.M)
	if err != nil {
		return nil, err
	}
	return code.PNG(), nil
}

func computeTOTP(secret string, step int64) (string, error) {
	clean := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil {
		return "", err
	}
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(step))
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (uint32(sum[offset]&0x7f) << 24) |
		(uint32(sum[offset+1]) << 16) |
		(uint32(sum[offset+2]) << 8) |
		uint32(sum[offset+3])
	return fmt.Sprintf("%06d", code%1_000_000), nil
}

func (g *GateManager) verifyTOTP(secret, input string, now time.Time) bool {
	code := strings.TrimSpace(strings.ReplaceAll(input, " ", ""))
	if len(code) != totpDigits {
		return false
	}
	curStep := now.Unix() / totpPeriodSec
	var matchedStep int64 = -1
	for _, delta := range []int64{0, -1, 1} {
		step := curStep + delta
		if step < 0 {
			continue
		}
		want, err := computeTOTP(secret, step)
		if err != nil {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(want), []byte(code)) == 1 {
			matchedStep = step
			break
		}
	}
	if matchedStep < 0 {
		return false
	}
	// Prevent single-step TOTP replay while allowing normal login within adjacent step.
	g.mu.Lock()
	defer g.mu.Unlock()
	if matchedStep <= g.lastTOTPStep {
		return false
	}
	g.lastTOTPStep = matchedStep
	return true
}

func hashGatePassword(password string) (string, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk, err := scrypt.Key([]byte(password), salt, 16384, 8, 1, 32)
	if err != nil {
		return "", err
	}
	return "scrypt$16384$8$1$" + hex.EncodeToString(salt) + "$" + hex.EncodeToString(dk), nil
}

func verifyGatePassword(stored, password string) bool {
	parts := strings.Split(stored, "$")
	if len(parts) != 6 || parts[0] != "scrypt" {
		return false
	}
	n, err1 := strconv.Atoi(parts[1])
	r, err2 := strconv.Atoi(parts[2])
	p, err3 := strconv.Atoi(parts[3])
	salt, err4 := hex.DecodeString(parts[4])
	want, err5 := hex.DecodeString(parts[5])
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || n < 1024 || r < 1 || p < 1 {
		return false
	}
	dk, err := scrypt.Key([]byte(password), salt, n, r, p, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(dk, want) == 1
}

func (g *GateManager) signToken(cookieKeyHex, kind string, expUnix int64) (string, error) {
	key, err := hex.DecodeString(cookieKeyHex)
	if err != nil || len(key) < 16 {
		return "", errors.New("invalid cookie key")
	}
	nonce, err := randomHex(8)
	if err != nil {
		return "", err
	}
	payload := fmt.Sprintf("%s.%d.%s", kind, expUnix, nonce)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	sig := hex.EncodeToString(mac.Sum(nil))
	return payload + "." + sig, nil
}

func (g *GateManager) verifyToken(cookieKeyHex, kind, token string, now time.Time) bool {
	key, err := hex.DecodeString(cookieKeyHex)
	if err != nil || len(key) < 16 {
		return false
	}
	parts := strings.Split(token, ".")
	if len(parts) != 4 || parts[0] != kind {
		return false
	}
	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || now.Unix() > expUnix {
		return false
	}
	payload := parts[0] + "." + parts[1] + "." + parts[2]
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(payload))
	wantSig := hex.EncodeToString(mac.Sum(nil))
	return subtle.ConstantTimeCompare([]byte(wantSig), []byte(parts[3])) == 1
}

func (g *GateManager) clientBucket(r *http.Request, trustCF bool) string {
	if trustCF {
		if cfIP := strings.TrimSpace(r.Header.Get("CF-Connecting-IP")); net.ParseIP(cfIP) != nil {
			return "cf:" + cfIP
		}
		if realIP := strings.TrimSpace(r.Header.Get("X-Real-IP")); net.ParseIP(realIP) != nil {
			return "xr:" + realIP
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || host == "" {
		return "global"
	}
	return "peer:" + host
}

func (g *GateManager) checkRateLimit(bucket string, now time.Time) (bool, time.Duration) {
	g.mu.Lock()
	defer g.mu.Unlock()
	st, ok := g.failures[bucket]
	if !ok {
		return true, 0
	}
	if !st.lockedUntil.IsZero() {
		if now.Before(st.lockedUntil) {
			return false, st.lockedUntil.Sub(now)
		}
		delete(g.failures, bucket)
		return true, 0
	}
	if now.Sub(st.windowStart) > gateFailureWindow {
		delete(g.failures, bucket)
	}
	return true, 0
}

func (g *GateManager) recordFailure(bucket string, now time.Time) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if len(g.failures) >= gateMaxRateEntries {
		for k, v := range g.failures {
			if now.After(v.lockedUntil) && now.Sub(v.windowStart) > gateFailureWindow {
				delete(g.failures, k)
			}
		}
		if len(g.failures) >= gateMaxRateEntries {
			clear(g.failures)
		}
	}
	st, ok := g.failures[bucket]
	if !ok || now.Sub(st.windowStart) > gateFailureWindow {
		st = &gateFailureState{windowStart: now}
		g.failures[bucket] = st
	}
	st.count++
	if st.count >= gateMaxFailures {
		st.lockedUntil = now.Add(gateLockoutDur)
	}
}

func (g *GateManager) recordSuccess(bucket string) {
	g.mu.Lock()
	delete(g.failures, bucket)
	g.mu.Unlock()
}

func isRequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	if strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https") {
		return true
	}
	if strings.Contains(strings.ToLower(r.Header.Get("CF-Visitor")), `"https"`) {
		return true
	}
	return false
}

func sanitizeNextPath(next string) string {
	next = strings.TrimSpace(next)
	if next == "" || !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") || strings.HasPrefix(next, "/\\") {
		return "/"
	}
	if strings.HasPrefix(next, gatePathPrefix) {
		return "/"
	}
	return next
}

func stripGateCookie(r *http.Request) {
	vals := r.Header.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var kept []string
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			eq := strings.IndexByte(p, '=')
			if eq <= 0 {
				kept = append(kept, p)
				continue
			}
			if strings.TrimSpace(p[:eq]) == gateCookieName {
				continue
			}
			kept = append(kept, p)
		}
	}
	if len(kept) == 0 {
		r.Header.Del("Cookie")
	} else {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// Wrap protects an HTTP route handler with the built-in Zero-Trust Gate when enabled.
func (g *GateManager) Wrap(routeName string, requireGate bool, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := g.store.Config()
		if !cfg.Gate.Enabled || !requireGate {
			next.ServeHTTP(w, r)
			return
		}
		sec := g.store.Secrets()
		now := g.now()

		if r.URL.Path == gatePathPrefix+"/login" {
			g.handleGateLogin(w, r, routeName, cfg.Gate, sec, now)
			return
		}
		if r.URL.Path == gatePathPrefix+"/logout" {
			g.handleGateLogout(w, r)
			return
		}

		if ck, err := r.Cookie(gateCookieName); err == nil && g.verifyToken(sec.CookieKeyHex, "sess", ck.Value, now) {
			stripGateCookie(r)
			next.ServeHTTP(w, r)
			return
		}

		accept := strings.ToLower(r.Header.Get("Accept"))
		if r.Method == http.MethodGet && strings.Contains(accept, "text/html") && !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			target := sanitizeNextPath(r.URL.RequestURI())
			http.Redirect(w, r, gatePathPrefix+"/login?next="+url.QueryEscape(target), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":"gate_auth_required","message":"ZTEPlus SSH Tunnel gate authentication required"}`))
	})
}

func (g *GateManager) handleGateLogout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     gateCookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isRequestHTTPS(r),
	})
	http.Redirect(w, r, gatePathPrefix+"/login", http.StatusFound)
}

func (g *GateManager) handleGateLogin(w http.ResponseWriter, r *http.Request, routeName string, gs GateSettings, sec GateSecrets, now time.Time) {
	nextPath := sanitizeNextPath(r.URL.Query().Get("next"))
	if r.Method == http.MethodGet {
		g.renderGatePage(w, routeName, gs.Mode, sec.CookieKeyHex, nextPath, "", http.StatusOK, now)
		return
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 8<<10)
	if err := r.ParseForm(); err != nil {
		g.renderGatePage(w, routeName, gs.Mode, sec.CookieKeyHex, nextPath, "表单提交格式无效", http.StatusBadRequest, now)
		return
	}
	nextPath = sanitizeNextPath(r.FormValue("next"))
	csrfToken := r.FormValue("csrf")
	if !g.verifyToken(sec.CookieKeyHex, "csrf", csrfToken, now) {
		g.renderGatePage(w, routeName, gs.Mode, sec.CookieKeyHex, nextPath, "验证页面已过期，请重新输入", http.StatusForbidden, now)
		return
	}

	bucket := g.clientBucket(r, gs.TrustCFHeader)
	if allowed, retry := g.checkRateLimit(bucket, now); !allowed {
		msg := fmt.Sprintf("尝试次数过多，请 %d 秒后重试", int(retry.Seconds())+1)
		g.renderGatePage(w, routeName, gs.Mode, sec.CookieKeyHex, nextPath, msg, http.StatusTooManyRequests, now)
		return
	}

	passOK := true
	totpOK := true
	if gs.Mode == "password" || gs.Mode == "both" {
		passOK = verifyGatePassword(sec.PasswordHash, r.FormValue("password"))
	}
	if gs.Mode == "totp" || gs.Mode == "both" {
		totpOK = g.verifyTOTP(sec.TOTPSecret, r.FormValue("totp"), now)
	}
	if !passOK || !totpOK {
		g.recordFailure(bucket, now)
		g.renderGatePage(w, routeName, gs.Mode, sec.CookieKeyHex, nextPath, "动态码或门禁密码不正确", http.StatusUnauthorized, now)
		return
	}

	g.recordSuccess(bucket)
	ttl := time.Duration(gs.SessionHours) * time.Hour
	exp := now.Add(ttl)
	sessVal, err := g.signToken(sec.CookieKeyHex, "sess", exp.Unix())
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     gateCookieName,
		Value:    sessVal,
		Path:     "/",
		Expires:  exp,
		MaxAge:   int(ttl.Seconds()),
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		Secure:   isRequestHTTPS(r),
	})
	http.Redirect(w, r, nextPath, http.StatusSeeOther)
}

func (g *GateManager) renderGatePage(w http.ResponseWriter, routeName, mode, cookieKeyHex, nextPath, errMsg string, status int, now time.Time) {
	csrf, _ := g.signToken(cookieKeyHex, "csrf", now.Add(15*time.Minute).Unix())
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'")
	w.WriteHeader(status)

	var fields strings.Builder
	if mode == "password" || mode == "both" {
		fields.WriteString(`<label><span>门禁密码</span><input type="password" name="password" autocomplete="current-password" required></label>`)
	}
	if mode == "totp" || mode == "both" {
		fields.WriteString(`<label><span>6 位动态验证码（TOTP）</span><input type="text" name="totp" inputmode="numeric" pattern="[0-9 ]{6,8}" maxlength="8" autocomplete="one-time-code" placeholder="000000" required autofocus></label>`)
	}
	errHTML := ""
	if errMsg != "" {
		errHTML = `<div class="err">` + html.EscapeString(errMsg) + `</div>`
	}

	page := fmt.Sprintf(`<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>远程访问验证 · %s</title>
<style>
:root{color-scheme:light dark;font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Microsoft YaHei",sans-serif}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:#f1f2f4;color:#191b21;padding:16px}
@media(prefers-color-scheme:dark){body{background:#111214;color:#eef1f5}.card{background:#1c1d20;border-color:#2d3038}input{background:#25262b;border-color:#3a404c;color:#eef1f5}}
.card{width:100%%;max-width:380px;background:#fff;border:1px solid #e2e5ec;border-radius:16px;padding:24px;box-shadow:0 8px 28px rgba(0,0,0,.08)}
h1{font-size:18px;margin:0 0 6px}p{margin:0 0 18px;font-size:13px;opacity:.72}
form{display:flex;flex-direction:column;gap:14px}
label{display:flex;flex-direction:column;gap:6px;font-size:13px}
input{padding:10px 12px;border:1px solid #cfd5df;border-radius:10px;font-size:15px}
button{padding:11px;border:0;border-radius:10px;background:#1663ed;color:#fff;font-size:14px;font-weight:600;cursor:pointer}
.err{padding:10px 12px;border-radius:10px;background:#fdeeee;color:#b93232;font-size:13px;margin-bottom:12px}
</style>
</head>
<body>
<main class="card">
<h1>安全访问门禁</h1>
<p>正在访问：%s</p>
%s
<form method="post" action="%s/login">
<input type="hidden" name="csrf" value="%s">
<input type="hidden" name="next" value="%s">
%s
<button type="submit">验证并进入</button>
</form>
</main>
</body>
</html>`,
		html.EscapeString(routeName),
		html.EscapeString(routeName),
		errHTML,
		gatePathPrefix,
		html.EscapeString(csrf),
		html.EscapeString(nextPath),
		fields.String(),
	)
	_, _ = w.Write([]byte(page))
}
