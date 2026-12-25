package applet

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	summaryTimeout      = 4 * time.Second
	summaryHeartbeat    = 60 * time.Second
	summaryMinChangeGap = 2 * time.Second
	summaryMaxTextRunes = 256
	summaryMaxMetrics   = 6
)

type hostAPIClient struct {
	baseURL string
	token   string
	client  *http.Client
	sseHTTP *http.Client
}

func newHostAPIClientFromEnv() *hostAPIClient {
	return newHostAPIClient(os.Getenv("RPKG_HOST_API"), os.Getenv("RPKG_HOST_TOKEN"))
}

func newHostAPIClient(rawBase, token string) *hostAPIClient {
	base := strings.TrimRight(strings.TrimSpace(rawBase), "/")
	token = strings.TrimSpace(token)
	if base == "" || token == "" {
		return nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "http" || u.User != nil {
		return nil
	}
	ip := net.ParseIP(u.Hostname())
	if ip == nil || !ip.IsLoopback() {
		return nil
	}
	return &hostAPIClient{
		baseURL: base,
		token:   token,
		client: &http.Client{
			Timeout:       5 * time.Second,
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		sseHTTP: &http.Client{
			Transport:     &http.Transport{Proxy: nil},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

func (c *hostAPIClient) Enabled() bool {
	return c != nil && c.baseURL != "" && c.token != ""
}

func (c *hostAPIClient) FetchLANIP(ctx context.Context) (string, error) {
	if !c.Enabled() {
		return "", nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/v1/network", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return "", fmt.Errorf("host network api HTTP %d", resp.StatusCode)
	}
	var payload struct {
		OK      bool `json:"ok"`
		Network struct {
			LANIP string `json:"lan_ip"`
		} `json:"network"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&payload); err != nil {
		return "", err
	}
	return strings.TrimSpace(payload.Network.LANIP), nil
}

func (c *hostAPIClient) FetchDevices(ctx context.Context) ([]LANDevice, error) {
	if !c.Enabled() {
		return []LANDevice{}, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/v1/devices", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("host devices api HTTP %d", resp.StatusCode)
	}
	var payload struct {
		OK      bool        `json:"ok"`
		Devices []LANDevice `json:"devices"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return nil, err
	}
	out := make([]LANDevice, 0, len(payload.Devices))
	for _, d := range payload.Devices {
		if strings.TrimSpace(d.IP) == "" {
			continue
		}
		out = append(out, d)
	}
	return out, nil
}

// FetchPlugins calls GET $RPKG_HOST_API/v1/plugins (RPKG v1.2 scope plugins:read).
// Older 2.1.x hosts returning 404 or 403 degrade gracefully with supported=false and nil error.
func (c *hostAPIClient) FetchPlugins(ctx context.Context) ([]HostPlugin, bool, error) {
	if !c.Enabled() {
		return []HostPlugin{}, false, nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, c.baseURL+"/v1/plugins", nil)
	if err != nil {
		return []HostPlugin{}, false, err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	resp, err := c.client.Do(req)
	if err != nil {
		return []HostPlugin{}, false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusForbidden {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return []HostPlugin{}, false, nil
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return []HostPlugin{}, false, fmt.Errorf("host plugins api HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Plugins []HostPlugin `json:"plugins"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&payload); err != nil {
		return []HostPlugin{}, false, err
	}
	out := make([]HostPlugin, 0, len(payload.Plugins))
	for _, p := range payload.Plugins {
		p.ID = strings.TrimSpace(p.ID)
		if p.ID == "" {
			continue
		}
		out = append(out, p)
	}
	return out, true, nil
}

// SubscribeEvents maintains a long-lived SSE stream to $RPKG_HOST_API/v1/events.
func (c *hostAPIClient) SubscribeEvents(ctx context.Context, onEvent func(eventType string, data []byte)) {
	if !c.Enabled() || onEvent == nil {
		return
	}
	backoff := 2 * time.Second
	for {
		if ctx.Err() != nil {
			return
		}
		err := c.readEventStream(ctx, onEvent)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			log.Printf("ssh-tunnel: host events stream interrupted: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (c *hostAPIClient) readEventStream(ctx context.Context, onEvent func(eventType string, data []byte)) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.baseURL+"/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := c.sseHTTP.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 4096), 64*1024)
	curEvent := ""
	var dataLines []string
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			if curEvent != "" {
				var data []byte
				if len(dataLines) > 0 {
					data = []byte(strings.Join(dataLines, "\n"))
				}
				onEvent(curEvent, data)
			}
			curEvent = ""
			dataLines = nil
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
			continue
		}
		if strings.HasPrefix(line, "data:") {
			val := strings.TrimPrefix(line, "data:")
			val = strings.TrimPrefix(val, " ")
			dataLines = append(dataLines, val)
		}
	}
	return scanner.Err()
}

type hostNotifier struct {
	url    string
	token  string
	client *http.Client
}

func newHostNotifierFromEnv() *hostNotifier {
	rawURL := strings.TrimSpace(os.Getenv("RPKG_NOTIFY_URL"))
	token := strings.TrimSpace(os.Getenv("RPKG_NOTIFY_TOKEN"))
	if rawURL == "" {
		if base := strings.TrimRight(strings.TrimSpace(os.Getenv("RPKG_HOST_API")), "/"); base != "" {
			rawURL = base + "/notify"
		}
	}
	if token == "" {
		token = strings.TrimSpace(os.Getenv("RPKG_HOST_TOKEN"))
	}
	return newHostNotifier(rawURL, token, nil)
}

func newHostNotifier(rawURL, token string, client *http.Client) *hostNotifier {
	rawURL = strings.TrimSpace(rawURL)
	token = strings.TrimSpace(token)
	if rawURL != "" {
		u, err := url.Parse(rawURL)
		if err != nil || u.Scheme != "http" || u.User != nil {
			rawURL = ""
		} else if ip := net.ParseIP(u.Hostname()); ip == nil || !ip.IsLoopback() {
			rawURL = ""
		}
	}
	if client == nil {
		client = &http.Client{
			Timeout:       8 * time.Second,
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	return &hostNotifier{url: rawURL, token: token, client: client}
}

func (n *hostNotifier) Enabled() bool {
	return n != nil && n.url != "" && n.token != ""
}

func (n *hostNotifier) Send(ctx context.Context, title, message, level, key string) {
	if !n.Enabled() || strings.TrimSpace(message) == "" {
		return
	}
	body, err := json.Marshal(map[string]string{
		"title":   strings.TrimSpace(title),
		"message": strings.TrimSpace(message),
		"level":   strings.TrimSpace(level),
		"key":     strings.TrimSpace(key),
	})
	if err != nil {
		return
	}
	sendCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sendCtx, http.MethodPost, n.url, bytes.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+n.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := n.client.Do(req)
	if err != nil {
		log.Printf("ssh-tunnel: host notify skipped: %v", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
}

type summaryPayload struct {
	Text    string            `json:"text"`
	Metrics map[string]string `json:"metrics,omitempty"`
}

type summaryReporter struct {
	endpoint string
	token    string
	client   *http.Client
	build    func() summaryPayload
	wake     chan struct{}
	cancel   context.CancelFunc
	wg       sync.WaitGroup
}

func newSummaryReporter(host *hostAPIClient, build func() summaryPayload) *summaryReporter {
	if !host.Enabled() || build == nil {
		return nil
	}
	return &summaryReporter{
		endpoint: host.baseURL + "/v1/summary",
		token:    host.token,
		client:   host.client,
		build:    build,
		wake:     make(chan struct{}, 1),
	}
}

func (r *summaryReporter) start(parent context.Context) {
	if r == nil {
		return
	}
	ctx, cancel := context.WithCancel(parent)
	r.cancel = cancel
	r.wg.Add(1)
	go func() {
		defer r.wg.Done()
		var lastSent []byte
		var lastAt time.Time
		flush := func(force bool) {
			data, err := marshalSummary(r.build())
			if err != nil {
				return
			}
			now := time.Now()
			if !force && bytes.Equal(data, lastSent) {
				return
			}
			if !force && !lastAt.IsZero() && now.Sub(lastAt) < summaryMinChangeGap {
				return
			}
			if r.post(ctx, data) {
				lastSent = data
				lastAt = now
			}
		}
		flush(true)
		ticker := time.NewTicker(summaryHeartbeat)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-r.wake:
				flush(false)
			case <-ticker.C:
				flush(true)
			}
		}
	}()
}

func (r *summaryReporter) trigger() {
	if r == nil {
		return
	}
	select {
	case r.wake <- struct{}{}:
	default:
	}
}

func (r *summaryReporter) stop() {
	if r == nil {
		return
	}
	if r.cancel != nil {
		r.cancel()
	}
	r.wg.Wait()
}

func (r *summaryReporter) post(ctx context.Context, body []byte) bool {
	reqCtx, cancel := context.WithTimeout(ctx, summaryTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, r.endpoint, bytes.NewReader(body))
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+r.token)
	req.Header.Set("Content-Type", "application/json")
	resp, err := r.client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 300
}

func marshalSummary(p summaryPayload) ([]byte, error) {
	p.Text = truncateRunes(strings.TrimSpace(p.Text), summaryMaxTextRunes)
	if len(p.Metrics) > summaryMaxMetrics {
		trimmed := make(map[string]string, summaryMaxMetrics)
		for k, v := range p.Metrics {
			if len(trimmed) >= summaryMaxMetrics {
				break
			}
			trimmed[k] = v
		}
		p.Metrics = trimmed
	}
	return json.Marshal(p)
}

func truncateRunes(s string, limit int) string {
	if utf8.RuneCountInString(s) <= limit {
		return s
	}
	n := 0
	for i := range s {
		if n == limit {
			return s[:i]
		}
		n++
	}
	return s
}

func buildRuntimeSummary(st StatusResponse) summaryPayload {
	stateLabel := map[string]string{
		"disabled":     "未启用",
		"unconfigured": "待配置 VPS",
		"connecting":   "连接中",
		"connected":    "已连接",
		"reconnecting": "重连中",
		"error":        "异常",
	}[st.State]
	if stateLabel == "" {
		stateLabel = st.State
	}

	gateLabel := "关闭"
	if st.Gate.Enabled {
		gateLabel = strings.ToUpper(st.Gate.Mode)
	}

	var text string
	if st.Connected {
		text = fmt.Sprintf("SSH 穿透已连接 · %d/%d 条规则活跃 · 延迟 %dms",
			st.ActiveRoutes, len(st.Routes), st.LatencyMs)
	} else if st.LastError != "" && st.Enabled {
		text = fmt.Sprintf("SSH 穿透%s · %s", stateLabel, truncateRunes(st.LastError, 120))
	} else {
		text = fmt.Sprintf("SSH 穿透%s · 共 %d 条规则", stateLabel, len(st.Routes))
	}

	return summaryPayload{
		Text: text,
		Metrics: map[string]string{
			"状态": stateLabel,
			"规则": fmt.Sprintf("%d/%d", st.ActiveRoutes, len(st.Routes)),
			"延迟": fmt.Sprintf("%dms", st.LatencyMs),
			"连接": fmt.Sprintf("%d", st.TotalConns),
			"门禁": gateLabel,
			"流量": formatBytesCompact(st.TotalRxBytes + st.TotalTxBytes),
		},
	}
}

func formatBytesCompact(b int64) string {
	switch {
	case b >= 1<<30:
		return fmt.Sprintf("%.1f GiB", float64(b)/float64(1<<30))
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
