package applet

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const pluginCacheTTL = 5 * time.Second

type resolvedPluginTarget struct {
	scheme string
	host   string
	port   int
	addr   string
}

type pluginPortResolver struct {
	fetch func(ctx context.Context) ([]HostPlugin, bool, error)
	now   func() time.Time
	ttl   time.Duration

	mu        sync.Mutex
	cached    []HostPlugin
	fetchedAt time.Time
	supported bool
}

func newPluginPortResolver(hostAPI *hostAPIClient) *pluginPortResolver {
	if hostAPI == nil {
		return nil
	}
	return &pluginPortResolver{
		fetch: hostAPI.FetchPlugins,
		now:   time.Now,
		ttl:   pluginCacheTTL,
	}
}

func (r *pluginPortResolver) resolve(ctx context.Context, pluginID, lanIP string, forceRefresh bool) (resolvedPluginTarget, bool) {
	if r == nil || r.fetch == nil || pluginID == "" {
		return resolvedPluginTarget{}, false
	}
	now := r.now()
	r.mu.Lock()
	fresh := !r.fetchedAt.IsZero() && now.Sub(r.fetchedAt) < r.ttl
	cached := r.cached
	r.mu.Unlock()

	if !fresh || forceRefresh {
		plugins, supported, err := r.fetch(ctx)
		if err == nil {
			r.mu.Lock()
			r.cached = plugins
			r.supported = supported
			r.fetchedAt = r.now()
			cached = plugins
			r.mu.Unlock()
		} else if forceRefresh {
			return resolvedPluginTarget{}, false
		}
	}

	for _, p := range cached {
		if !strings.EqualFold(p.ID, pluginID) {
			continue
		}
		if !p.Running {
			return resolvedPluginTarget{}, false
		}
		return resolvePluginHTTPPort(p, lanIP)
	}
	return resolvedPluginTarget{}, false
}

// resolvePluginHTTPPort resolves only an active HTTP/HTTPS UI port for a discovered plugin.
// Raw TCP lan_ports are intentionally ignored to avoid blindly exposing non-HTTP listeners.
func resolvePluginHTTPPort(p HostPlugin, lanIP string) (resolvedPluginTarget, bool) {
	if p.ActiveAdminPort >= 1 && p.ActiveAdminPort <= 65535 {
		return resolvedPluginTarget{
			scheme: "http",
			host:   "127.0.0.1",
			port:   p.ActiveAdminPort,
			addr:   net.JoinHostPort("127.0.0.1", strconv.Itoa(p.ActiveAdminPort)),
		}, true
	}
	raw := strings.TrimSpace(p.DirectUIURL)
	if raw == "" {
		return resolvedPluginTarget{}, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil {
		return resolvedPluginTarget{}, false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return resolvedPluginTarget{}, false
	}
	h := u.Hostname()
	ip := net.ParseIP(h)
	if ip == nil {
		return resolvedPluginTarget{}, false
	}
	// Restrict discovered plugin UI targets to loopback or the router's own LAN IP.
	if !ip.IsLoopback() && (strings.TrimSpace(lanIP) == "" || !strings.EqualFold(h, strings.TrimSpace(lanIP))) {
		return resolvedPluginTarget{}, false
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if pStr := u.Port(); pStr != "" {
		parsed, err := strconv.Atoi(pStr)
		if err != nil || parsed < 1 || parsed > 65535 {
			return resolvedPluginTarget{}, false
		}
		port = parsed
	}
	return resolvedPluginTarget{
		scheme: scheme,
		host:   h,
		port:   port,
		addr:   net.JoinHostPort(h, strconv.Itoa(port)),
	}, true
}

// parseIngressHost validates and normalizes an incoming HTTP Host header for
// strict wildcard subdomain routing. Literal IPs, malformed values, traversal
// characters, empty labels, and trailing dots are rejected.
func parseIngressHost(rawHost string) (string, bool) {
	raw := strings.TrimSpace(rawHost)
	if raw == "" || len(raw) > 253 {
		return "", false
	}
	if strings.ContainsAny(raw, " \t\r\n/\\@?#%\"';,<>|&`$") {
		return "", false
	}
	for i := 0; i < len(raw); i++ {
		if raw[i] < 0x20 || raw[i] == 0x7f {
			return "", false
		}
	}

	host := raw
	if strings.Contains(raw, ":") {
		h, portStr, err := net.SplitHostPort(raw)
		if err != nil || h == "" || portStr == "" {
			return "", false
		}
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return "", false
		}
		host = h
	}
	if strings.HasPrefix(host, "[") || strings.HasSuffix(host, "]") {
		return "", false
	}
	if net.ParseIP(host) != nil {
		return "", false
	}

	host = strings.ToLower(host)
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") || strings.Contains(host, "..") {
		return "", false
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, lbl := range labels {
		if !subdomainRE.MatchString(lbl) {
			return "", false
		}
	}
	return host, true
}

func serviceToRoute(svc IngressService) Route {
	scheme := strings.ToLower(strings.TrimSpace(svc.TargetScheme))
	if scheme != "https" {
		scheme = "http"
	}
	return Route{
		ID:                 "wc-" + svc.ID,
		Name:               svc.Name,
		Enabled:            svc.Enabled,
		Mode:               "http",
		TargetScheme:       scheme,
		TargetHost:         svc.TargetHost,
		TargetPort:         svc.TargetPort,
		Subdomain:          svc.Subdomain,
		RewriteHost:        svc.RewriteHost,
		BlockMCP:           svc.BlockMCP,
		InsecureSkipVerify: svc.InsecureSkipVerify,
		RequireGate:        svc.RequireGate,
	}
}

func countEnabledIngress(services []IngressService) int {
	n := 0
	for _, svc := range services {
		if svc.Enabled {
			n++
		}
	}
	return n
}

func wildcardActive(wc WildcardConfig) bool {
	return wc.Enabled && strings.TrimSpace(wc.BaseDomain) != "" && countEnabledIngress(wc.Services) > 0
}

func wildcardSpecEqual(a, b WildcardConfig) bool {
	if a.Enabled != b.Enabled ||
		!strings.EqualFold(a.BaseDomain, b.BaseDomain) ||
		a.RemoteBind != b.RemoteBind ||
		a.RemotePort != b.RemotePort ||
		a.ExternalAuthConfirmed != b.ExternalAuthConfirmed ||
		len(a.Services) != len(b.Services) {
		return false
	}
	for i := range a.Services {
		if a.Services[i] != b.Services[i] {
			return false
		}
	}
	return true
}

func wrapWildcardFailClosedAuth(svc IngressService, store *Store, next http.Handler) http.Handler {
	if !svc.RequireGate && svc.PluginID == "" {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cfg := store.Config()
		if !cfg.Gate.Enabled && !cfg.Wildcard.ExternalAuthConfirmed {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"auth_required","message":"该泛域名服务已触发安全保护：请先开启内建 2FA 门禁，或在泛域名入口确认已配置外部认证网关。"}`))
			return
		}
		next.ServeHTTP(w, r)
	})
}

func buildDynamicPluginHandler(svc IngressService, store *Store, gate *GateManager, resolver *pluginPortResolver, counters *routeCounters) http.Handler {
	transport := &http.Transport{
		Proxy: nil,
		DialContext: (&net.Dialer{
			Timeout:   8 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		MaxIdleConns:          8,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   8 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: svc.InsecureSkipVerify,
		},
	}

	makeProxy := func(target resolvedPluginTarget, onDialErr func(err error)) *httputil.ReverseProxy {
		return &httputil.ReverseProxy{
			Transport:     transport,
			FlushInterval: -1,
			Director: func(req *http.Request) {
				targetHeaderHost := formatTargetHostHeader(target.scheme, target.host, target.port)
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
				req.URL.Scheme = target.scheme
				req.URL.Host = target.addr
				if _, ok := req.Header["User-Agent"]; !ok {
					req.Header.Set("User-Agent", "")
				}
				if svc.RewriteHost {
					req.Host = targetHeaderHost
					origin := target.scheme + "://" + targetHeaderHost
					if req.Header.Get("Origin") != "" {
						req.Header.Set("Origin", origin)
					}
					if ref := req.Header.Get("Referer"); ref != "" {
						if ru, err := url.Parse(ref); err == nil {
							ru.Scheme = target.scheme
							ru.Host = targetHeaderHost
							req.Header.Set("Referer", ru.String())
						} else {
							req.Header.Set("Referer", origin+"/")
						}
					}
				} else {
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
				targetHeaderHost := formatTargetHostHeader(target.scheme, target.host, target.port)
				if svc.RewriteHost {
					if loc := resp.Header.Get("Location"); loc != "" {
						if lu, err := url.Parse(loc); err == nil && lu.Host != "" {
							if strings.EqualFold(lu.Host, targetHeaderHost) || strings.EqualFold(lu.Host, target.addr) {
								lu.Scheme = ""
								lu.Host = ""
								resp.Header.Set("Location", lu.String())
							}
						}
					}
				}
				if cookies := resp.Header.Values("Set-Cookie"); len(cookies) > 0 {
					updated := make([]string, 0, len(cookies))
					for _, ck := range cookies {
						out := ck
						if svc.RewriteHost {
							out = stripCookieDomain(out, target.host)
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
				if onDialErr != nil {
					onDialErr(err)
					return
				}
				w.Header().Set("Content-Type", "text/plain; charset=utf-8")
				w.WriteHeader(http.StatusBadGateway)
				_, _ = fmt.Fprintf(w, "ZTEPlus SSH Tunnel: 无法连接插件服务 (%s)，请检查插件是否在线。\n", svc.Name)
			},
		}
	}

	core := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		counters.totalRequests.Add(1)
		if svc.BlockMCP && isBlockedMCPRequest(r) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"error":"mcp_blocked","message":"此远程穿透规则已禁用 MCP/HA 接口访问"}`))
			return
		}
		target, ok := resolver.resolve(r.Context(), svc.PluginID, store.LANIP(), false)
		if !ok {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusServiceUnavailable)
			_, _ = w.Write([]byte(`{"error":"plugin_unavailable","message":"目标插件当前未运行或未提供可用 HTTP 管理端口"}`))
			return
		}

		cw := &countingResponseWriter{ResponseWriter: w, tx: &counters.txBytes}
		if r.Body != nil {
			r.Body = &countingReadCloser{ReadCloser: r.Body, rx: &counters.rxBytes}
		}

		var dialErr error
		idempotent := r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions
		proxy := makeProxy(target, func(err error) {
			dialErr = err
		})
		proxy.ServeHTTP(cw, r)
		if dialErr == nil {
			return
		}

		// On transport error, refresh the plugin snapshot once; retry safe idempotent methods if port moved.
		nextTarget, ok2 := resolver.resolve(r.Context(), svc.PluginID, store.LANIP(), true)
		if ok2 && idempotent && nextTarget.addr != target.addr {
			makeProxy(nextTarget, nil).ServeHTTP(cw, r)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusBadGateway)
		_, _ = fmt.Fprintf(w, `{"error":"plugin_unreachable","message":"无法连接插件实时端口 (%s)"}`, target.addr)
	})

	var handler http.Handler = core
	if gate != nil {
		handler = gate.Wrap(svc.Name, svc.RequireGate, core)
	}
	return wrapWildcardFailClosedAuth(svc, store, handler)
}

func buildWildcardHTTPHandler(wc WildcardConfig, store *Store, gate *GateManager, resolver *pluginPortResolver, getCounters func(id string) *routeCounters, totalReqs *atomic.Int64) http.Handler {
	baseDomain := strings.ToLower(strings.Trim(strings.TrimSpace(wc.BaseDomain), "."))
	byHost := make(map[string]http.Handler, len(wc.Services))
	for _, svc := range wc.Services {
		if !svc.Enabled {
			continue
		}
		sub := strings.ToLower(strings.TrimSpace(svc.Subdomain))
		if sub == "" || !subdomainRE.MatchString(sub) || baseDomain == "" {
			continue
		}
		var counters *routeCounters
		if getCounters != nil {
			counters = getCounters(svc.ID)
		}
		if counters == nil {
			counters = &routeCounters{}
		}
		var h http.Handler
		if svc.PluginID != "" {
			h = buildDynamicPluginHandler(svc, store, gate, resolver, counters)
		} else {
			h = wrapWildcardFailClosedAuth(svc, store, buildRouteHTTPHandler(serviceToRoute(svc), store, gate, counters))
		}
		byHost[sub+"."+baseDomain] = h
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host, ok := parseIngressHost(r.Host)
		if !ok {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("ZTEPlus SSH Tunnel: 无效的请求域名。\n"))
			return
		}
		h, exists := byHost[host]
		if !exists {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("ZTEPlus SSH Tunnel: 未知或未启用的子域名。\n"))
			return
		}
		if totalReqs != nil {
			totalReqs.Add(1)
		}
		h.ServeHTTP(w, r)
	})
}
