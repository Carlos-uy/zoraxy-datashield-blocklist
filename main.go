package main

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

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
	VersionMinor:          9,
	VersionPatch:          5,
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
	uiRouter.HandleFunc("/api/ntfy-test", e.ntfyTestHandler, mux)
	uiRouter.HandleFunc("/api/check-ip", e.checkIPHandler, mux)
	uiRouter.HandleFunc("/api/block-page", e.blockPageHandler, mux)
	uiRouter.HandleFunc("/api/settings", e.settingsHandler, mux)
	uiRouter.HandleFunc("/api/add-ip", e.listHandler(func(c *config) *[]string { return &c.ManualBlocklist }, true, false), mux)
	uiRouter.HandleFunc("/api/remove-ip", e.listHandler(func(c *config) *[]string { return &c.ManualBlocklist }, false, false), mux)
	uiRouter.HandleFunc("/api/allow-add", e.listHandler(func(c *config) *[]string { return &c.Allowlist }, true, true), mux)
	uiRouter.HandleFunc("/api/allow-remove", e.listHandler(func(c *config) *[]string { return &c.Allowlist }, false, true), mux)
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
	Loaded          bool           `json:"loaded"`
	IPCount         int64          `json:"ip_count"`
	LastUpdated     time.Time      `json:"last_updated"`
	BlockedCount    int64          `json:"blocked_count"`
	Sources         []sourceStatus `json:"sources"`
	BlocklistURL    string         `json:"blocklist_url"` // first source, kept for compatibility
	RefreshMinutes  int            `json:"refresh_minutes"`
	MinValidEntries int            `json:"min_valid_entries"`
	ManualIPs       []string       `json:"manual_ips"`
	Allowlist       []string       `json:"allowlist"`
	AllowHosts      []hostStatus   `json:"allow_hosts"`
	TrustedProxies  []string       `json:"trusted_proxies"`
	BlockPageFile   string         `json:"block_page_file"`
	BlockPage       blockPageInfo  `json:"block_page"`
	BlockPageEnv    string         `json:"block_page_env,omitempty"` // value of the env override, if set
	Alerts          []string       `json:"alerts"`                   // stale lists right now (sorted)
	AlertBanner     bool           `json:"alert_banner"`
	AlertNtfy       bool           `json:"alert_ntfy"`
	NtfyURL         string         `json:"ntfy_url"`
	NtfyTokenSet    bool           `json:"ntfy_token_set"`
	AlertVars       []alertVar     `json:"alert_vars"`
	AlertTitle      string         `json:"alert_title"`
	AlertText       string         `json:"alert_text"`
	RecoverTitle    string         `json:"recover_title"`
	RecoverText     string         `json:"recover_text"`
	RecentBlocks    []blockEvent   `json:"recent_blocks"`
	TopIPs          []topIP        `json:"top_ips"`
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
		AlertBanner:     cfg.bannerOn(),
		AlertNtfy:       cfg.AlertNtfy,
		NtfyURL:         cfg.NtfyURL,
		NtfyTokenSet:    cfg.NtfyToken != "",
		AlertVars:       alertVars,
		AlertTitle:      cfg.AlertTitle,
		AlertText:       cfg.AlertText,
		RecoverTitle:    cfg.RecoverTitle,
		RecoverText:     cfg.RecoverText,
		Alerts:          []string{},
		TrustedProxies:  cfg.TrustedProxies,
		BlockPageFile:   cfg.BlockPageFile,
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

type settingsRequest struct {
	BlocklistURLs   []string `json:"blocklist_urls"`
	RefreshMinutes  int      `json:"refresh_minutes"`
	MinValidEntries int      `json:"min_valid_entries"`
	TrustedProxies  []string `json:"trusted_proxies"`
	BlockPageFile   string   `json:"block_page_file"`
	// Alert settings: nil means "leave unchanged". NtfyToken "" clears the stored token.
	AlertBanner *bool   `json:"alert_banner"`
	AlertNtfy   *bool   `json:"alert_ntfy"`
	NtfyURL     *string `json:"ntfy_url"`
	NtfyToken   *string `json:"ntfy_token"`
	// Custom ntfy texts (nil = unchanged, "" = back to the default text).
	AlertTitle   *string `json:"alert_title"`
	AlertText    *string `json:"alert_text"`
	RecoverTitle *string `json:"recover_title"`
	RecoverText  *string `json:"recover_text"`
}

// settingsHandler replaces the sources, refresh interval, minimum list size and trusted proxies.
// An empty URL list resets to the default Data-Shield list.
func (e *engine) settingsHandler(w http.ResponseWriter, r *http.Request) {
	requirePost(func(w http.ResponseWriter, r *http.Request) {
		var req settingsRequest
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		if err := dec.Decode(&req); err != nil {
			http.Error(w, "Bad Request: invalid JSON body", http.StatusBadRequest)
			return
		}

		var urls []string
		for _, u := range req.BlocklistURLs {
			u = strings.TrimSpace(u)
			if u == "" {
				continue
			}
			if err := validateURL(u); err != nil {
				http.Error(w, fmt.Sprintf("Bad Request: %q: %v", clip(u, 80), err), http.StatusBadRequest)
				return
			}
			if !slices.Contains(urls, u) {
				urls = append(urls, u)
			}
		}
		if len(urls) > maxSources {
			http.Error(w, fmt.Sprintf("Bad Request: at most %d lists are supported", maxSources), http.StatusBadRequest)
			return
		}
		if req.RefreshMinutes != 0 && (req.RefreshMinutes < minRefreshMinutes || req.RefreshMinutes > maxRefreshMinutes) {
			http.Error(w, fmt.Sprintf("Bad Request: refresh_minutes must be between %d and %d", minRefreshMinutes, maxRefreshMinutes), http.StatusBadRequest)
			return
		}
		if req.MinValidEntries < 0 {
			http.Error(w, "Bad Request: min_valid_entries must not be negative", http.StatusBadRequest)
			return
		}
		req.BlockPageFile = strings.TrimSpace(req.BlockPageFile)
		if req.BlockPageFile != "" {
			if err := validBlockPageName(req.BlockPageFile); err != nil {
				http.Error(w, "Bad Request: "+err.Error(), http.StatusBadRequest)
				return
			}
		}
		for _, p := range req.TrustedProxies {
			if strings.TrimSpace(p) == "" {
				continue
			}
			if _, err := parseEntry(p); err != nil {
				http.Error(w, fmt.Sprintf("Bad Request: trusted proxy %q: %v", clip(p, 80), err), http.StatusBadRequest)
				return
			}
		}

		if req.NtfyURL != nil {
			u := strings.TrimSpace(*req.NtfyURL)
			if u != "" {
				if err := validateURL(u); err != nil {
					http.Error(w, "Bad Request: ntfy_url: "+err.Error(), http.StatusBadRequest)
					return
				}
			}
			req.NtfyURL = &u
		}
		if req.AlertNtfy != nil && *req.AlertNtfy {
			cur := e.config().NtfyURL
			if req.NtfyURL != nil {
				cur = *req.NtfyURL
			}
			if cur == "" {
				http.Error(w, "Bad Request: enter a ntfy URL to enable ntfy alerts", http.StatusBadRequest)
				return
			}
		}

		for _, f := range []struct {
			name  string
			v     *string
			limit int
		}{
			{"alert_title", req.AlertTitle, maxAlertTitleRunes}, {"recover_title", req.RecoverTitle, maxAlertTitleRunes},
			{"alert_text", req.AlertText, maxAlertTextRunes}, {"recover_text", req.RecoverText, maxAlertTextRunes},
		} {
			if f.v != nil && utf8.RuneCountInString(strings.TrimSpace(*f.v)) > f.limit {
				http.Error(w, fmt.Sprintf("Bad Request: %s must be at most %d characters", f.name, f.limit), http.StatusBadRequest)
				return
			}
		}

		newSources, err := e.update(func(c *config) error {
			for _, f := range []struct {
				dst *string
				v   *string
			}{{&c.AlertTitle, req.AlertTitle}, {&c.AlertText, req.AlertText}, {&c.RecoverTitle, req.RecoverTitle}, {&c.RecoverText, req.RecoverText}} {
				if f.v != nil {
					*f.dst = *f.v
				}
			}
			if req.AlertBanner != nil {
				v := *req.AlertBanner
				c.AlertBanner = &v
			}
			if req.NtfyURL != nil {
				c.NtfyURL = *req.NtfyURL
			}
			if req.NtfyToken != nil {
				c.NtfyToken = *req.NtfyToken
			}
			if req.AlertNtfy != nil {
				c.AlertNtfy = *req.AlertNtfy
			}
			c.BlocklistURLs = urls // normalize() restores the default when empty
			c.RefreshMinutes = req.RefreshMinutes
			c.MinValidEntries = req.MinValidEntries
			c.TrustedProxies = req.TrustedProxies
			c.BlockPageFile = req.BlockPageFile
			return nil
		})
		if err != nil {
			log.Printf("[datashield] Could not save settings: %v", err)
			http.Error(w, "Internal Server Error: could not save settings", http.StatusInternalServerError)
			return
		}
		e.page.invalidate()
		e.signalReschedule()
		if newSources {
			go func() {
				if err := e.refreshAll(false); err != nil && !errors.Is(err, errRefreshBusy) {
					log.Printf("[datashield] Refresh after settings change failed: %v", err)
				}
			}()
		}
		writeJSON(w, map[string]string{"status": "saved"})
	})(w, r)
}

// listHandler adds or removes one IP/CIDR (query parameter "ip") in a user-managed list.
func (e *engine) listHandler(field func(*config) *[]string, add, hosts bool) http.HandlerFunc {
	return requirePost(func(w http.ResponseWriter, r *http.Request) {
		raw := strings.TrimSpace(r.URL.Query().Get("ip"))
		if raw == "" {
			http.Error(w, "Bad Request: missing ip parameter", http.StatusBadRequest)
			return
		}
		var entry string
		p, perr := parseEntry(raw)
		if perr == nil {
			entry = canonical(p)
		} else if h, ok := normalizeHostname(raw); ok && hosts {
			entry = h
		} else {
			what := "IP address or CIDR"
			if hosts {
				what = "IP address, CIDR or host name"
			}
			http.Error(w, "Bad Request: must be a valid "+what+" ("+perr.Error()+")", http.StatusBadRequest)
			return
		}

		_, err := e.update(func(c *config) error {
			list := field(c)
			if add {
				if len(*list) >= maxListEntries {
					return fmt.Errorf("list is full (%d entries)", maxListEntries)
				}
				if !slices.Contains(*list, entry) {
					*list = append(*list, entry)
				}
			} else {
				*list = slices.DeleteFunc(*list, func(s string) bool { return s == entry })
			}
			sort.Strings(*list)
			return nil
		})
		if err != nil {
			http.Error(w, "Bad Request: "+err.Error(), http.StatusBadRequest)
			return
		}
		status := "removed"
		if add {
			status = "added"
		}
		writeJSON(w, map[string]string{"status": status, "ip": entry})
	})
}
