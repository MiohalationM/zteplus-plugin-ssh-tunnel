// Package applet implements the ZTEPlus SSH reverse tunnel gateway plugin
// for both standalone .rpkg builds and zteplus-box multi-call composition.
package applet

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func envOrDefault(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func defaultAdminListen() string {
	v := strings.TrimSpace(os.Getenv("RPKG_ADMIN_PORT"))
	if p, err := strconv.Atoi(v); err == nil && p >= 1 && p <= 65535 {
		return "127.0.0.1:" + strconv.Itoa(p)
	}
	return "127.0.0.1:9124"
}

func makeAdminClient(socketPath, listenAddr string) (*http.Client, string) {
	if strings.TrimSpace(socketPath) != "" {
		sock := strings.TrimSpace(socketPath)
		return &http.Client{
			Timeout: 8 * time.Second,
			Transport: &http.Transport{
				Proxy:             nil,
				DisableKeepAlives: true,
				DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, "unix", sock)
				},
			},
		}, "http://unix"
	}
	return &http.Client{
		Timeout:   8 * time.Second,
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
	}, "http://" + listenAddr
}

func runStatusCLI(socketPath, listenAddr string) error {
	client, base := makeAdminClient(socketPath, listenAddr)
	resp, err := client.Get(base + "/api/status")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var st StatusResponse
	if err := json.Unmarshal(body, &st); err != nil {
		fmt.Println(strings.TrimSpace(string(body)))
		return nil
	}
	stateText := map[string]string{
		"disabled":     "未启用",
		"unconfigured": "待配置 VPS",
		"connecting":   "连接中",
		"connected":    "已连接",
		"reconnecting": "重连中",
		"error":        "异常",
	}[st.State]
	if stateText == "" {
		stateText = st.State
	}
	serverText := st.Server.Host
	if serverText == "" {
		serverText = "未配置"
	} else {
		serverText = net.JoinHostPort(serverText, strconv.Itoa(st.Server.Port))
	}
	msg := fmt.Sprintf("SSH 穿透 %s | VPS %s | 活跃规则 %d/%d | 延迟 %dms | 连接 %d | 流量 %s",
		stateText, serverText, st.ActiveRoutes, len(st.Routes), st.LatencyMs, st.TotalConns,
		formatBytesCompact(st.TotalRxBytes+st.TotalTxBytes))
	if st.LastError != "" {
		msg += " | 提示: " + st.LastError
	}
	fmt.Println(msg)
	return nil
}

func runReconnectCLI(socketPath, listenAddr string) error {
	client, base := makeAdminClient(socketPath, listenAddr)
	resp, err := client.Post(base+"/api/reconnect", "application/json", strings.NewReader("{}"))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<10))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	fmt.Println("已触发 SSH 隧道立即重连")
	return nil
}

// Main runs the ssh-tunnel applet using a local FlagSet so it composes cleanly in zteplus-box.
func Main() {
	flags := flag.NewFlagSet("ssh-tunnel", flag.ContinueOnError)
	socketPath := flags.String("socket", strings.TrimSpace(os.Getenv("RPKG_ADMIN_SOCKET")), "Unix domain socket path for admin UI")
	listenAddr := flags.String("listen", defaultAdminListen(), "fallback HTTP listen address when --socket is empty")
	dataDir := flags.String("data-dir", envOrDefault("RPKG_DATA_DIR", "."), "persistent data directory")
	runtimeDir := flags.String("runtime-dir", envOrDefault("RPKG_RUNTIME_DIR", "/tmp/zteplus-ssh-tunnel"), "tmpfs runtime directory")
	lanIP := flags.String("lan-ip", envOrDefault("RPKG_LAN_IP", "192.168.5.1"), "router LAN IP address")
	statusOnly := flags.Bool("status", false, "query running daemon status and exit")
	reconnectOnly := flags.Bool("reconnect", false, "trigger tunnel reconnect and exit")

	if err := flags.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		os.Exit(2)
	}

	if *statusOnly {
		if err := runStatusCLI(*socketPath, *listenAddr); err != nil {
			fmt.Fprintf(os.Stderr, "ssh-tunnel: 获取状态失败: %v\n", err)
			os.Exit(1)
		}
		return
	}
	if *reconnectOnly {
		if err := runReconnectCLI(*socketPath, *listenAddr); err != nil {
			fmt.Fprintf(os.Stderr, "ssh-tunnel: 触发重连失败: %v\n", err)
			os.Exit(1)
		}
		return
	}

	log.SetFlags(log.LstdFlags)
	if err := os.MkdirAll(*runtimeDir, 0o755); err != nil {
		log.Fatalf("ssh-tunnel: create runtime dir: %v", err)
	}

	store, err := newStore(*dataDir, *lanIP, defaultFreeSpace)
	if err != nil {
		log.Fatalf("ssh-tunnel: init store: %v", err)
	}

	hostAPI := newHostAPIClientFromEnv()
	notifier := newHostNotifierFromEnv()
	gate := newGateManager(store)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	// Refresh real LAN IP from host API when available.
	if hostAPI.Enabled() {
		if liveIP, err := hostAPI.FetchLANIP(ctx); err == nil && liveIP != "" {
			store.SetLANIP(liveIP)
		}
	}

	var summary *summaryReporter
	var tunnel *TunnelManager
	tunnel = newTunnelManager(store, gate, notifier, func() {
		if summary != nil {
			summary.trigger()
		}
	})
	tunnel.SetHostAPI(hostAPI)
	summary = newSummaryReporter(hostAPI, func() summaryPayload {
		return buildRuntimeSummary(tunnel.Snapshot(hostAPI.Enabled()))
	})

	tunnel.Start(ctx)
	summary.start(ctx)

	if hostAPI.Enabled() {
		go hostAPI.SubscribeEvents(ctx, func(evType string, data []byte) {
			handleHostEvent(evType, data, func() {
				if liveIP, err := hostAPI.FetchLANIP(ctx); err == nil && liveIP != "" {
					store.SetLANIP(liveIP)
				}
				tunnel.TriggerReconnect()
			})
		})
	}

	admin := newAdminServer(store, gate, tunnel, hostAPI, summary)
	ln, cleanupSock, err := bindAdminListener(*socketPath, *listenAddr)
	if err != nil {
		log.Fatalf("ssh-tunnel: bind admin listener: %v", err)
	}
	defer cleanupSock()

	srv := &http.Server{
		Handler:           admin.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	go func() {
		<-ctx.Done()
		shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_ = srv.Shutdown(shutCtx)
		cancel()
	}()

	log.Printf("ssh-tunnel: admin listening on %s (lan=%s)", ln.Addr().String(), store.LANIP())
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("ssh-tunnel: admin server error: %v", err)
	}

	summary.stop()
	tunnel.Stop()
}

type wanChangedPayload struct {
	Iface   string `json:"iface"`
	Up      *bool  `json:"up"`
	Payload *struct {
		Iface string `json:"iface"`
		Up    *bool  `json:"up"`
	} `json:"payload"`
}

func parseWANChangedPayload(data []byte) (up *bool, iface string) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, ""
	}
	var ev wanChangedPayload
	if err := json.Unmarshal(trimmed, &ev); err != nil {
		return nil, ""
	}
	up = ev.Up
	iface = strings.TrimSpace(ev.Iface)
	// ZTEPlus host wraps event fields inside {"type":...,"time":...,"payload":{...}}.
	if ev.Payload != nil {
		if ev.Payload.Up != nil {
			up = ev.Payload.Up
		}
		if pIface := strings.TrimSpace(ev.Payload.Iface); pIface != "" {
			iface = pIface
		}
	}
	return up, iface
}

func handleHostEvent(evType string, data []byte, onReconnect func()) bool {
	switch evType {
	case "wan_changed":
		up, iface := parseWANChangedPayload(data)
		if up != nil && !*up {
			if iface != "" {
				log.Printf("ssh-tunnel: received host event %q (iface=%s, up=false), skipping reconnect", evType, iface)
			} else {
				log.Printf("ssh-tunnel: received host event %q (up=false), skipping reconnect", evType)
			}
			return false
		}
		switch {
		case up != nil && iface != "":
			log.Printf("ssh-tunnel: received host event %q (iface=%s, up=%t), triggering immediate reconnect", evType, iface, *up)
		case up != nil:
			log.Printf("ssh-tunnel: received host event %q (up=%t), triggering immediate reconnect", evType, *up)
		case iface != "":
			log.Printf("ssh-tunnel: received host event %q (iface=%s), triggering immediate reconnect", evType, iface)
		default:
			log.Printf("ssh-tunnel: received host event %q, triggering immediate reconnect", evType)
		}
		if onReconnect != nil {
			onReconnect()
		}
		return true
	case "wan_ip_changed", "wan_reconnected":
		log.Printf("ssh-tunnel: received host event %q, triggering immediate reconnect", evType)
		if onReconnect != nil {
			onReconnect()
		}
		return true
	default:
		return false
	}
}

func bindAdminListener(socketPath, listenAddr string) (net.Listener, func(), error) {
	socketPath = strings.TrimSpace(socketPath)
	if socketPath != "" {
		if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
			return nil, func() {}, err
		}
		_ = os.Remove(socketPath)
		ln, err := net.Listen("unix", socketPath)
		if err != nil {
			return nil, func() {}, err
		}
		_ = os.Chmod(socketPath, 0o600)
		return ln, func() {
			_ = ln.Close()
			_ = os.Remove(socketPath)
		}, nil
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, func() {}, err
	}
	return ln, func() { _ = ln.Close() }, nil
}
