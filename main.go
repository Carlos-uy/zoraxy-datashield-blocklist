package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"sort"
	"strings"
	"syscall"
	"time"

	plugin "github.com/yax/zoraxy-datashield-blocklist/mod/zoraxy_plugin"
)

//go:embed ui
var uiFiles embed.FS

const pluginID = "fr.madyanne.zoraxy.datashield-blocklist"

var pluginSpec = plugin.IntroSpect{
	ID:                    pluginID,
	Name:                  "Data-Shield Blocklist",
	Author:                "Yax",
	AuthorContact:         "",
	Description:           "Blocks incoming connections from IPs listed in the Data-Shield IPv4 Blocklist (~100k IPs) and optional extra lists, with allowlist and trusted-proxy support.",
	URL:                   "https://github.com/Carlos-uy/zoraxy-datashield-blocklist",
	Type:                  plugin.PluginType_Router,
	VersionMajor:          1,
	VersionMinor:          12,
	VersionPatch:          1,
	DynamicCaptureSniff:   "/sniff",
	DynamicCaptureIngress: "/block",
	UIPath:                "/ui",
}

func main() {
	configSpec, err := plugin.ServeAndRecvSpec(&pluginSpec)
	if err != nil {
		log.Fatal("[datashield] Failed to receive configure spec:", err)
	}

	e := newEngine(".")
	e.load() // config + cached lists + stats: protection starts before any download completes

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		if err := e.refreshAll(false); err != nil {
			log.Printf("[datashield] Initial refresh failed (cached lists stay active): %v", err)
		}
	}()
	go e.refreshLoop(ctx)
	go e.statsLoop(ctx)
	go e.allowResolveLoop(ctx)
	go e.alertLoop(ctx)
	go e.userFilesLoop(ctx)

	// Persist the blocked counter when Zoraxy stops the plugin with a signal.
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigs
		cancel()
		e.saveStats()
		os.Exit(0)
	}()

	mux := http.NewServeMux()
	router := plugin.NewPathRouter()
	router.RegisterDynamicSniffHandler("/sniff", mux, e.sniffHandler)
	router.RegisterDynamicCaptureHandle("/block", mux, e.blockHandler)

	uiRouter := plugin.NewPluginEmbedUIRouter(pluginID, &uiFiles, "/ui", "/ui")
	uiRouter.RegisterTerminateHandler(func() {
		log.Println("[datashield] Plugin terminated by Zoraxy")
		cancel()
		e.saveStats()
	}, mux)
	uiRouter.HandleFunc("/api/status", e.statusHandler, mux)
	uiRouter.HandleFunc("/api/refresh", e.refreshHandler, mux)
	uiRouter.HandleFunc("/api/check-ip", e.checkIPHandler, mux)
	uiRouter.HandleFunc("/api/block-page", e.blockPageHandler, mux)
	uiRouter.AttachHandlerToMux(mux)

	addr := fmt.Sprintf("127.0.0.1:%d", configSpec.Port)
	log.Printf("[datashield] Plugin listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, mux))
}

// sniffHandler is called by Zoraxy for every incoming request.
// It returns SniffResultAccept to block the request, or SniffResultSkip to let it through.
func (e *engine) sniffHandler(req *plugin.DynamicSniffForwardRequest) plugin.SniffResult {
	ip, reason, blocked := e.evaluate(req.RemoteAddr, http.Header(req.Header))
	if !blocked {
		return plugin.SniffResultSkip
	}
	e.recordBlock(ip, req.Hostname, req.RequestURI, reason)
	e.pend.put(req.GetRequestUUID(), blockInfo{IP: ip.String(), Reason: reason})
	return plugin.SniffResultAccept
}

// ---- API ------------------------------------------------------------------------------------

type sourceStatus struct {
	URL         string    `json:"url"`
	ActiveURL   string    `json:"active_url,omitempty"`
	Count       int       `json:"count"`
	LastUpdated time.Time `json:"last_updated"`
	Error       string    `json:"error,omitempty"`
}

type statusResponse struct {
	Loaded          bool             `json:"loaded"`
	IPCount         int64            `json:"ip_count"`
	LastUpdated     time.Time        `json:"last_updated"`
	BlockedCount    int64            `json:"blocked_count"`
	Sources         []sourceStatus   `json:"sources"`
	BlocklistURL    string           `json:"blocklist_url"` // first source, kept for compatibility
	RefreshMinutes  int              `json:"refresh_minutes"`
	MinValidEntries int              `json:"min_valid_entries"`
	ManualIPs       []string         `json:"manual_ips"`
	Allowlist       []string         `json:"allowlist"`
	AllowHosts      []hostStatus     `json:"allow_hosts"`
	TrustedProxies  []string         `json:"trusted_proxies"`
	UserFiles       []userFileStatus `json:"user_files"`
	BlockPageFile   string           `json:"block_page_file"`
	BlockPageURL    string           `json:"block_page_url"`
	ConfigFile      string           `json:"config_file"`
	ConfigError     string           `json:"config_error,omitempty"`
	ConfigWarnings  []string         `json:"config_warnings"`
	ConfigMigrated  bool             `json:"config_migrated,omitempty"`
	LegacyJSON      bool             `json:"legacy_json,omitempty"`
	BlockPage       blockPageInfo    `json:"block_page"`
	BlockPageEnv    string           `json:"block_page_env,omitempty"` // value of the env override, if set
	Alerts          []string         `json:"alerts"`                   // stale lists right now (sorted)
	AlertBanner     bool             `json:"alert_banner"`
	RecentBlocks    []blockEvent     `json:"recent_blocks"`
	TopIPs          []topIP          `json:"top_ips"`
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(v)
}

// requirePost wraps state-changing handlers: only POST is accepted (never GET, so a plain link
// or <img> cannot trigger changes).
func requirePost(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
			return
		}
		h(w, r)
	}
}

func (e *engine) statusHandler(w http.ResponseWriter, r *http.Request) {
	cfg := e.config()
	resp := statusResponse{
		BlockedCount:    e.blocked.Load(),
		RefreshMinutes:  cfg.RefreshMinutes,
		MinValidEntries: cfg.MinValidEntries,
		ManualIPs:       cfg.ManualBlocklist,
		Allowlist:       cfg.Allowlist,
		AllowHosts:      e.allowHostStatus(),
		UserFiles:       e.userFileStatuses(),
		AlertBanner:     cfg.bannerOn(),
		Alerts:          []string{},
		TrustedProxies:  cfg.TrustedProxies,
		BlockPageFile:   cfg.BlockPageFile,
		BlockPageURL:    cfg.BlockPageURL,
		ConfigFile:      configFile,
		ConfigError:     e.cfgErr,
		ConfigWarnings:  append([]string{}, e.cfgWarnings...),
		ConfigMigrated:  e.cfgMigrated,
		LegacyJSON:      e.cfgLegacy,
		BlockPage:       e.page.status(),
		BlockPageEnv:    strings.TrimSpace(os.Getenv(blockPageEnv)),
		RecentBlocks:    e.recentBlocks(),
		TopIPs:          e.topIPs(10),
		Sources:         []sourceStatus{},
	}
	for _, info := range e.staleSources(time.Now()) {
		resp.Alerts = append(resp.Alerts, info.Msg)
	}
	sort.Strings(resp.Alerts)
	if len(cfg.BlocklistURLs) > 0 {
		resp.BlocklistURL = cfg.BlocklistURLs[0]
	}
	for _, s := range *e.sources.Load() {
		n := s.set.Load().size()
		s.mu.Lock()
		st := sourceStatus{URL: s.url, Count: n, LastUpdated: s.updated, Error: s.lastErr}
		active := s.active
		s.mu.Unlock()
		if active != "" {
			st.ActiveURL = redactURL(active)
		}
		resp.Sources = append(resp.Sources, st)
		resp.IPCount += int64(n)
		if n > 0 {
			resp.Loaded = true
		}
		if st.LastUpdated.After(resp.LastUpdated) {
			resp.LastUpdated = st.LastUpdated
		}
	}
	writeJSON(w, resp)
}

type checkResponse struct {
	IP          string   `json:"ip"`
	Valid       bool     `json:"valid"`
	Private     bool     `json:"private"`
	Allowlisted bool     `json:"allowlisted"`
	Manual      bool     `json:"manual"`
	Lists       []string `json:"lists"`
	Blocked     bool     `json:"blocked"`
}

// checkIPHandler (GET, read-only) tells where an address stands: private, allowlisted, in the
// manual list or in which downloaded lists, and whether it would be blocked.
func (e *engine) checkIPHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	resp := checkResponse{Lists: []string{}}
	ip, err := netip.ParseAddr(strings.TrimSpace(r.URL.Query().Get("ip")))
	if err != nil || ip.Zone() != "" {
		writeJSON(w, resp)
		return
	}
	ip = ip.Unmap()
	resp.Valid, resp.IP = true, ip.String()
	resp.Private = isPrivate(ip)
	resp.Allowlisted = e.isAllowed(ip)
	resp.Manual = e.manual.Load().contains(ip)
	for _, s := range *e.sources.Load() {
		if s.set.Load().contains(ip) {
			resp.Lists = append(resp.Lists, redactURL(s.url))
		}
	}
	resp.Blocked = !resp.Private && !resp.Allowlisted && (resp.Manual || len(resp.Lists) > 0)
	writeJSON(w, resp)
}

func (e *engine) refreshHandler(w http.ResponseWriter, r *http.Request) {
	requirePost(func(w http.ResponseWriter, r *http.Request) {
		go func() {
			if err := e.refreshAll(true); err != nil {
				log.Printf("[datashield] Manual refresh failed: %v", err)
			}
		}()
		writeJSON(w, map[string]string{"status": "refresh_started"})
	})(w, r)
}
