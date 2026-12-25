package applet

import (
	"bytes"
	"embed"
	"encoding/json"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"
)

//go:embed web/*
var embeddedWeb embed.FS

// AdminServer serves the plugin's local management API and native SDK Web UI.
type AdminServer struct {
	store   *Store
	gate    *GateManager
	tunnel  *TunnelManager
	hostAPI *hostAPIClient
	summary *summaryReporter
	now     func() time.Time
}

func newAdminServer(store *Store, gate *GateManager, tunnel *TunnelManager, hostAPI *hostAPIClient, summary *summaryReporter) *AdminServer {
	return &AdminServer{
		store:   store,
		gate:    gate,
		tunnel:  tunnel,
		hostAPI: hostAPI,
		summary: summary,
		now:     time.Now,
	}
}

func (s *AdminServer) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("GET /api/devices", s.handleDevices)
	mux.HandleFunc("GET /api/plugins", s.handlePlugins)
	mux.HandleFunc("GET /api/guides", s.handleGuides)

	mux.HandleFunc("PUT /api/server", s.handleUpdateServer)
	mux.HandleFunc("POST /api/server/probe", s.handleProbeServer)
	mux.HandleFunc("POST /api/server/test", s.handleTestServer)
	mux.HandleFunc("PUT /api/ingress", s.handleUpdateIngress)
	mux.HandleFunc("POST /api/key/rotate", s.handleRotateKey)
	mux.HandleFunc("POST /api/reconnect", s.handleReconnect)

	mux.HandleFunc("POST /api/routes", s.handleCreateRoute)
	mux.HandleFunc("PUT /api/routes/{id}", s.handleUpdateRoute)
	mux.HandleFunc("DELETE /api/routes/{id}", s.handleDeleteRoute)
	mux.HandleFunc("POST /api/routes/{id}/toggle", s.handleToggleRoute)

	mux.HandleFunc("PUT /api/gate", s.handleUpdateGate)
	mux.HandleFunc("POST /api/gate/totp/reset", s.handleResetTOTP)
	mux.HandleFunc("GET /api/gate/totp/qr", s.handleTOTPQR)
	mux.HandleFunc("POST /api/gate/revoke-sessions", s.handleRevokeGateSessions)

	webFS, err := fs.Sub(embeddedWeb, "web")
	if err == nil {
		fileSrv := http.FileServer(http.FS(webFS))
		mux.Handle("/", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			fileSrv.ServeHTTP(w, r)
		}))
	}
	return mux
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(payload)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]any{"ok": false, "error": msg})
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	dec := json.NewDecoder(r.Body)
	if err := dec.Decode(dst); err != nil {
		writeErr(w, http.StatusBadRequest, "请求 JSON 无效: "+err.Error())
		return false
	}
	return true
}

func (s *AdminServer) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *AdminServer) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleDevices(w http.ResponseWriter, r *http.Request) {
	devices, err := s.hostAPI.FetchDevices(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":      false,
			"devices": []LANDevice{},
			"error":   err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"devices": devices,
	})
}

func (s *AdminServer) handlePlugins(w http.ResponseWriter, r *http.Request) {
	plugins, supported, err := s.hostAPI.FetchPlugins(r.Context())
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":        false,
			"supported": false,
			"plugins":   []HostPlugin{},
			"error":     err.Error(),
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"supported": supported,
		"plugins":   plugins,
	})
}

func (s *AdminServer) handleGuides(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.Config()
	pub := ""
	if kp := s.store.KeyPair(); kp != nil {
		pub = kp.PublicKey
	}
	writeJSON(w, http.StatusOK, buildGuideBundle(cfg, pub, s.now()))
}

func (s *AdminServer) handleUpdateServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Enabled *bool         `json:"enabled"`
		Server  *ServerConfig `json:"server"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	cur := s.store.Config()
	srv := cur.Server
	if req.Server != nil {
		srv = *req.Server
	}
	if _, err := s.store.UpdateServer(req.Enabled, srv); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.tunnel.TriggerReconnect()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleProbeServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host string `json:"host"`
		Port int    `json:"port"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Port == 0 {
		req.Port = 22
	}
	res, err := probeSSHHostKey(r.Context(), req.Host, req.Port)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *AdminServer) handleTestServer(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Server *ServerConfig `json:"server"`
	}
	if r.Body != nil {
		raw, err := io.ReadAll(io.LimitReader(http.MaxBytesReader(w, r.Body, 64<<10), 64<<10))
		if err != nil {
			writeErr(w, http.StatusBadRequest, "请求体读取失败: "+err.Error())
			return
		}
		if len(bytes.TrimSpace(raw)) > 0 {
			if err := json.Unmarshal(raw, &req); err != nil {
				writeErr(w, http.StatusBadRequest, "请求 JSON 无效: "+err.Error())
				return
			}
		}
	}
	srv := s.store.Config().Server
	if req.Server != nil {
		srv = *req.Server
	}
	res := s.tunnel.TestConnection(r.Context(), srv)
	writeJSON(w, http.StatusOK, res)
}

func (s *AdminServer) handleUpdateIngress(w http.ResponseWriter, r *http.Request) {
	var wc WildcardConfig
	if !decodeJSONBody(w, r, &wc) {
		return
	}
	if _, err := s.store.UpdateWildcard(wc); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.tunnel.TriggerReconcile()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleRotateKey(w http.ResponseWriter, _ *http.Request) {
	if _, err := s.store.RotateKeyPair(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	s.tunnel.TriggerReconnect()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleReconnect(w http.ResponseWriter, _ *http.Request) {
	s.tunnel.TriggerReconnect()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已触发立即重连"})
}

func (s *AdminServer) handleCreateRoute(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Route
		TTLMinutes int `json:"ttl_minutes"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if req.Route.Enabled && req.TTLMinutes > 0 {
		req.Route.ExpiresAt = s.now().UTC().Add(time.Duration(req.TTLMinutes) * time.Minute).Format(time.RFC3339)
	}
	_, saved, err := s.store.UpsertRoute(req.Route, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.tunnel.TriggerReconcile()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"route":  saved,
		"status": s.tunnel.Snapshot(s.hostAPI.Enabled()),
	})
}

func (s *AdminServer) handleUpdateRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Route
		TTLMinutes *int `json:"ttl_minutes"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	req.Route.ID = id
	if req.TTLMinutes != nil {
		if req.Route.Enabled && *req.TTLMinutes > 0 {
			req.Route.ExpiresAt = s.now().UTC().Add(time.Duration(*req.TTLMinutes) * time.Minute).Format(time.RFC3339)
		} else {
			req.Route.ExpiresAt = ""
		}
	}
	_, saved, err := s.store.UpsertRoute(req.Route, false)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.tunnel.TriggerReconcile()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"route":  saved,
		"status": s.tunnel.Snapshot(s.hostAPI.Enabled()),
	})
}

func (s *AdminServer) handleDeleteRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	if _, err := s.store.DeleteRoute(id); err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	s.tunnel.TriggerReconcile()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleToggleRoute(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(r.PathValue("id"))
	var req struct {
		Enabled    bool `json:"enabled"`
		TTLMinutes int  `json:"ttl_minutes"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	if _, _, err := s.store.ToggleRoute(id, req.Enabled, req.TTLMinutes, s.now()); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.tunnel.TriggerReconcile()
	s.summary.trigger()
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleUpdateGate(w http.ResponseWriter, r *http.Request) {
	var req struct {
		GateSettings
		NewPassword string `json:"new_password"`
	}
	if !decodeJSONBody(w, r, &req) {
		return
	}
	_, _, err := s.store.UpdateGate(req.GateSettings, req.NewPassword)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	s.summary.trigger()
	writeJSON(w, http.StatusOK, s.tunnel.Snapshot(s.hostAPI.Enabled()))
}

func (s *AdminServer) handleResetTOTP(w http.ResponseWriter, _ *http.Request) {
	secret, uri, err := s.store.ResetTOTPSecret()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"secret":      secret,
		"otpauth_uri": uri,
	})
}

func (s *AdminServer) handleTOTPQR(w http.ResponseWriter, _ *http.Request) {
	sec := s.store.Secrets()
	if sec.TOTPSecret == "" {
		writeErr(w, http.StatusNotFound, "尚未生成 TOTP 密钥")
		return
	}
	cfg := s.store.Config()
	uri := buildTOTPURI(cfg.Gate.TOTPIssuer, "admin", sec.TOTPSecret)
	pngBytes, err := renderTOTPQRPNG(uri)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(pngBytes)
}

func (s *AdminServer) handleRevokeGateSessions(w http.ResponseWriter, _ *http.Request) {
	if err := s.store.RevokeGateSessions(); err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "已注销所有远程门禁登录态"})
}
