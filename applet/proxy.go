package applet

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"path"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type routeCounters struct {
	activeConns   atomic.Int64
	totalRequests atomic.Int64
	rxBytes       atomic.Int64
	txBytes       atomic.Int64
}

type extOriginCtxKey struct{}

type extOriginInfo struct {
	scheme string
	host   string
	https  bool
}

func resolveRouteTargetHost(route Route, lanIP string) string {
	if route.TargetHost == lanIPSentinel {
		if strings.TrimSpace(lanIP) != "" {
			return strings.TrimSpace(lanIP)
		}
		return "192.168.5.1"
	}
	return route.TargetHost
}

func formatTargetHostHeader(scheme, host string, port int) string {
	if (scheme == "http" && port == 80) || (scheme == "https" && port == 443) {
		if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
			return "[" + host + "]"
		}
		return host
	}
	return net.JoinHostPort(host, strconv.Itoa(port))
}

func isBlockedMCPPath(rawPath string) bool {
	cleaned := path.Clean("/" + rawPath)
	return cleaned == "/api/v1/mcp" ||
		strings.HasPrefix(cleaned, "/api/v1/mcp/") ||
		cleaned == "/api/v1/ha" ||
		strings.HasPrefix(cleaned, "/api/v1/ha/")
}

func isBlockedMCPRequest(r *http.Request) bool {
	if r == nil || r.URL == nil {
		return false
	}
	if isBlockedMCPPath(r.URL.Path) {
		return true
	}
	if raw := r.URL.RawPath; raw != "" {
		if unesc, err := url.PathUnescape(raw); err == nil && isBlockedMCPPath(unesc) {
			return true
		}
	}
	return false
}

func buildRouteHTTPHandler(route Route, store *Store, gate *GateManager, counters *routeCounters) http.Handler {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: route.InsecureSkipVerify,
		},
	}

	proxy := &httputil.ReverseProxy{
		Transport:     transport,
		FlushInterval: -1,
		Director: func(req *http.Request) {
			lanIP := store.LANIP()
			targetHost := resolveRouteTargetHost(route, lanIP)
			scheme := route.TargetScheme
			if scheme != "https" {
				scheme = "http"
			}
			targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(route.TargetPort))
			targetHeaderHost := formatTargetHostHeader(scheme, targetHost, route.TargetPort)

			extHTTPS := isRequestHTTPS(req)
			extScheme := "http"
			if extHTTPS {
				extScheme = "https"
			}
			extHost := req.Host
			*req = *req.WithContext(context.WithValue(req.Context(), extOriginCtxKey{}, extOriginInfo{
				scheme: extScheme,
				host:   extHost,
				https:  extHTTPS,
			}))

			req.URL.Scheme = scheme
			req.URL.Host = targetAddr
			if _, ok := req.Header["User-Agent"]; !ok {
				req.Header.Set("User-Agent", "")
			}

			if route.RewriteHost {
				// Adapt stock router UIs (e.g., ZTE cspd :80) that validate Host/Origin/Referer.
				req.Host = targetHeaderHost
				origin := scheme + "://" + targetHeaderHost
				if req.Header.Get("Origin") != "" {
					req.Header.Set("Origin", origin)
				}
				if ref := req.Header.Get("Referer"); ref != "" {
					if ru, err := url.Parse(ref); err == nil {
						ru.Scheme = scheme
						ru.Host = targetHeaderHost
						req.Header.Set("Referer", ru.String())
					} else {
						req.Header.Set("Referer", origin+"/")
					}
				}
			} else {
				// Preserve external Host (required by ZTEPlus :9099 originAllowed & Home Assistant).
				if req.Header.Get("X-Forwarded-Host") == "" && extHost != "" {
					req.Header.Set("X-Forwarded-Host", extHost)
				}
				if req.Header.Get("X-Forwarded-Proto") == "" {
					req.Header.Set("X-Forwarded-Proto", extScheme)
				}
			}
		},
		ModifyResponse: func(resp *http.Response) error {
			info, _ := resp.Request.Context().Value(extOriginCtxKey{}).(extOriginInfo)
			lanIP := store.LANIP()
			targetHost := resolveRouteTargetHost(route, lanIP)
			scheme := route.TargetScheme
			if scheme != "https" {
				scheme = "http"
			}
			targetHeaderHost := formatTargetHostHeader(scheme, targetHost, route.TargetPort)

			if route.RewriteHost {
				if loc := resp.Header.Get("Location"); loc != "" {
					if lu, err := url.Parse(loc); err == nil && lu.Host != "" {
						if strings.EqualFold(lu.Host, targetHeaderHost) || strings.EqualFold(lu.Host, net.JoinHostPort(targetHost, strconv.Itoa(route.TargetPort))) {
							lu.Scheme = ""
							lu.Host = ""
							resp.Header.Set("Location", lu.String())
						}
					}
				}
			}

			// Upgrade cookies for HTTPS external clients and strip internal target Domain overrides.
			if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
				updated := make([]string, 0, len(cookies))
				for _, ck := range cookies {
					out := ck
					if route.RewriteHost {
						out = stripCookieDomain(out, targetHost)
					}
					if info.https && !hasCookieAttr(out, "secure") {
						out += "; Secure"
					}
					updated = append(updated, out)
				}
				resp.Header["Set-Cookie"] = updated
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			if errors.Is(err, context.Canceled) {
				return
			}
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = fmt.Fprintf(w, "ZTEPlus SSH Tunnel: 无法连接内网目标服务 (%s)，请检查目标设备是否在线。\n", route.Name)
		},
	}

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counters.totalRequests.Add(1)
		if route.BlockMCP && isBlockedMCPRequest(r) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"mcp_blocked","message":"此远程穿透规则已禁用 MCP/HA 接口访问"}`))
			return
		}
		cw := &countingResponseWriter{ResponseWriter: w, tx: &counters.txBytes}
		if r.Body != nil {
			r.Body = &countingReadCloser{ReadCloser: r.Body, rx: &counters.rxBytes}
		}
		proxy.ServeHTTP(cw, r)
	})

	var handler http.Handler = core
	if gate != nil {
		handler = gate.Wrap(route.Name, route.RequireGate, core)
	}
	return handler
}

func hasCookieAttr(setCookie, attr string) bool {
	for _, part := range strings.Split(setCookie, ";") {
		if strings.EqualFold(strings.TrimSpace(part), attr) {
			return true
		}
	}
	return false
}

func stripCookieDomain(setCookie, targetHost string) string {
	parts := strings.Split(setCookie, ";")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if len(trimmed) > 7 && strings.EqualFold(trimmed[:7], "domain=") {
			dom := strings.TrimPrefix(strings.TrimSpace(trimmed[7:]), ".")
			if strings.EqualFold(dom, targetHost) {
				continue
			}
		}
		out = append(out, part)
	}
	return strings.Join(out, ";")
}

type countingReadCloser struct {
	io.ReadCloser
	rx *atomic.Int64
}

func (c *countingReadCloser) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	if n > 0 {
		c.rx.Add(int64(n))
	}
	return n, err
}

type countingResponseWriter struct {
	http.ResponseWriter
	tx *atomic.Int64
}

func (w *countingResponseWriter) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	if n > 0 {
		w.tx.Add(int64(n))
	}
	return n, err
}

func (w *countingResponseWriter) Flush() {
	if fl, ok := w.ResponseWriter.(http.Flusher); ok {
		fl.Flush()
	}
}

func (w *countingResponseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	hj, ok := w.ResponseWriter.(http.Hijacker)
	if !ok {
		return nil, nil, errors.New("hijacking not supported")
	}
	return hj.Hijack()
}

func (w *countingResponseWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

type countingListener struct {
	net.Listener
	active    *atomic.Int64
	mu        sync.Mutex
	conns     map[net.Conn]struct{}
	closed    bool
	closeOnce sync.Once
	closeErr  error
}

func newCountingListener(ln net.Listener, active *atomic.Int64) *countingListener {
	return &countingListener{
		Listener: ln,
		active:   active,
		conns:    make(map[net.Conn]struct{}),
	}
}

func (l *countingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	if l.closed {
		l.mu.Unlock()
		_ = c.Close()
		return nil, net.ErrClosed
	}
	tc := &trackedConn{Conn: c, parent: l, active: l.active}
	if l.conns == nil {
		l.conns = make(map[net.Conn]struct{})
	}
	l.conns[tc] = struct{}{}
	l.mu.Unlock()
	l.active.Add(1)
	return tc, nil
}

func (l *countingListener) Close() error {
	l.mu.Lock()
	l.closed = true
	l.mu.Unlock()
	l.closeOnce.Do(func() {
		l.closeErr = l.Listener.Close()
	})
	return l.closeErr
}

// CloseAll immediately closes every active and hijacked connection (e.g. WebSocket/SSE)
// accepted through this listener so removed routes/services drop cleanly.
func (l *countingListener) CloseAll() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.closed = true
	snapshot := make([]net.Conn, 0, len(l.conns))
	for c := range l.conns {
		snapshot = append(snapshot, c)
	}
	clear(l.conns)
	l.mu.Unlock()
	for _, c := range snapshot {
		_ = c.Close()
	}
}

type trackedConn struct {
	net.Conn
	parent *countingListener
	active *atomic.Int64
	closed atomic.Bool
}

func (c *trackedConn) Close() error {
	if c.closed.CompareAndSwap(false, true) {
		c.active.Add(-1)
		if c.parent != nil {
			c.parent.mu.Lock()
			delete(c.parent.conns, c)
			c.parent.mu.Unlock()
		}
	}
	return c.Conn.Close()
}

func serveTCPForward(ctx context.Context, ln net.Listener, route Route, store *Store, counters *routeCounters) {
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	for {
		remoteConn, err := ln.Accept()
		if err != nil {
			return
		}
		counters.activeConns.Add(1)
		counters.totalRequests.Add(1)
		go func(rc net.Conn) {
			stopClose := context.AfterFunc(ctx, func() { _ = rc.Close() })
			defer func() {
				stopClose()
				_ = rc.Close()
				counters.activeConns.Add(-1)
			}()
			targetHost := resolveRouteTargetHost(route, store.LANIP())
			targetAddr := net.JoinHostPort(targetHost, strconv.Itoa(route.TargetPort))
			dialCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
			var d net.Dialer
			localConn, err := d.DialContext(dialCtx, "tcp", targetAddr)
			cancel()
			if err != nil {
				return
			}
			defer localConn.Close()

			done := make(chan struct{}, 2)
			copyStream := func(dst, src net.Conn, counter *atomic.Int64) {
				n, _ := io.Copy(dst, src)
				if n > 0 {
					counter.Add(n)
				}
				if cw, ok := dst.(interface{ CloseWrite() error }); ok {
					_ = cw.CloseWrite()
				}
				done <- struct{}{}
			}
			go copyStream(localConn, rc, &counters.rxBytes)
			go copyStream(rc, localConn, &counters.txBytes)

			select {
			case <-ctx.Done():
			case <-done:
				select {
				case <-done:
				case <-time.After(2 * time.Second):
				case <-ctx.Done():
				}
			}
		}(remoteConn)
	}
}
