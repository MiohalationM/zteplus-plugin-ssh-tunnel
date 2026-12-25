package applet

import (
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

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

func buildWildcardHTTPHandler(wc WildcardConfig, store *Store, gate *GateManager, getCounters func(id string) *routeCounters, totalReqs *atomic.Int64) http.Handler {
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
		byHost[sub+"."+baseDomain] = buildRouteHTTPHandler(serviceToRoute(svc), store, gate, counters)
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
