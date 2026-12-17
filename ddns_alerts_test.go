package main

import (
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNormalizeHostname(t *testing.T) {
	ok := map[string]string{"Home.Example.com": "home.example.com", "my-ddns.duckdns.org.": "my-ddns.duckdns.org", "a.b": "a.b"}
	for in, want := range ok {
		if got, valid := normalizeHostname(in); !valid || got != want {
			t.Errorf("normalizeHostname(%q) = %q, %v; want %q", in, got, valid, want)
		}
	}
	for _, bad := range []string{"", "localhost", "1.2.3.4", "1.2.3", "bad_name.example.com", "-a.example.com", "a..b", "exa mple.com", "http://x.com", strings.Repeat("a", 64) + ".com"} {
		if _, valid := normalizeHostname(bad); valid {
			t.Errorf("normalizeHostname(%q) accepted", bad)
		}
	}
	got := cleanAllow([]string{"HOME.example.com", "home.example.com", "1.2.3.4", "10.0.0.0/8", "bad_host", "203.0.113.0/24"})
	want := []string{"home.example.com", "1.2.3.4", "10.0.0.0/8", "203.0.113.0/24"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("cleanAllow = %v, want %v", got, want)
	}
}

type fakeDNS struct {
	mu    sync.Mutex
	addrs map[string][]netip.Addr
	err   error
}

func (f *fakeDNS) set(host string, ips ...string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []netip.Addr
	for _, s := range ips {
		out = append(out, netip.MustParseAddr(s))
	}
	f.addrs[host] = out
}

func (f *fakeDNS) lookup(_ context.Context, host string) ([]netip.Addr, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	return f.addrs[host], nil
}

func TestAllowlistHostnameFollowsDNS(t *testing.T) {
	e := newTestEngine(t)
	dns := &fakeDNS{addrs: map[string][]netip.Addr{}}
	e.lookup = dns.lookup
	dns.set("home.example.com", "8.8.8.8")

	if _, err := e.update(func(c *config) error {
		c.ManualBlocklist = []string{"8.8.8.8", "9.9.9.9"}
		c.Allowlist = []string{"home.example.com"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	blocked := func(ip string) bool { _, _, b := e.evaluate(ip+":1", http.Header{}); return b }

	if !blocked("8.8.8.8") {
		t.Fatal("before the first lookup the address is not allowed yet and must be blocked")
	}
	e.resolveAllow(ctx)
	if blocked("8.8.8.8") {
		t.Fatal("resolved address must be allowed")
	}
	if !blocked("9.9.9.9") {
		t.Fatal("other manual entries must stay blocked")
	}

	// The home IP changes: the old one is blocked again, the new one allowed.
	dns.set("home.example.com", "9.9.9.9")
	e.resolveAllow(ctx)
	if !blocked("8.8.8.8") || blocked("9.9.9.9") {
		t.Fatal("allowlist did not follow the DNS change")
	}

	// A failing lookup keeps the last good address and reports the error.
	dns.err = errors.New("servfail")
	e.resolveAllow(ctx)
	if blocked("9.9.9.9") {
		t.Fatal("last good address must stay allowed when DNS fails")
	}
	st := e.allowHostStatus()
	if len(st) != 1 || st[0].Error != "servfail" || len(st[0].IPs) != 1 || st[0].IPs[0] != "9.9.9.9" {
		t.Fatalf("status = %+v", st)
	}

	// Removing the host name revokes its addresses immediately.
	if _, err := e.update(func(c *config) error { c.Allowlist = nil; return nil }); err != nil {
		t.Fatal(err)
	}
	if !blocked("9.9.9.9") {
		t.Fatal("removed host name must stop allowing its addresses")
	}
}

func TestAllowHandlerAcceptsHostnamesButBlocklistDoesNot(t *testing.T) {
	e := newTestEngine(t)
	allow := e.listHandler(func(c *config) *[]string { return &c.Allowlist }, true, true)
	manual := e.listHandler(func(c *config) *[]string { return &c.ManualBlocklist }, true, false)
	post := func(h http.HandlerFunc, ip string) int {
		rr := httptest.NewRecorder()
		h(rr, httptest.NewRequest(http.MethodPost, "/x?ip="+ip, nil))
		return rr.Code
	}
	if c := post(allow, "Home.Example.com"); c != http.StatusOK {
		t.Fatalf("allow host: %d", c)
	}
	if got := e.config().Allowlist; len(got) != 1 || got[0] != "home.example.com" {
		t.Fatalf("allowlist = %v", got)
	}
	if c := post(manual, "home.example.com"); c != http.StatusBadRequest {
		t.Fatalf("manual blocklist must reject host names, got %d", c)
	}
	if c := post(allow, "not_a_host"); c != http.StatusBadRequest {
		t.Fatalf("garbage accepted: %d", c)
	}
}

func staleEngine(t *testing.T) (*engine, *source) {
	t.Helper()
	e := newTestEngine(t)
	u := "https://lists.example/list.txt?token=secret"
	if _, err := e.update(func(c *config) error { c.BlocklistURLs = []string{u}; return nil }); err != nil {
		t.Fatal(err)
	}
	return e, (*e.sources.Load())[0]
}

func TestStaleSources(t *testing.T) {
	e, s := staleEngine(t)
	now := time.Now()
	e.started = now.Add(-5 * time.Minute)
	if len(e.staleSources(now)) != 0 {
		t.Fatal("fresh start must not alert")
	}
	e.started = now.Add(-31 * time.Minute)
	got := e.staleSources(now)
	if len(got) != 1 || !strings.Contains(got[s.url].Msg, "not loaded") || strings.Contains(got[s.url].Msg, "secret") {
		t.Fatalf("never loaded: %v", got)
	}
	s.mu.Lock()
	s.updated, s.lastErr = now.Add(-2*time.Hour), "boom"
	s.mu.Unlock()
	if len(e.staleSources(now)) != 0 {
		t.Fatal("2h old list is fine")
	}
	s.mu.Lock()
	s.updated = now.Add(-25 * time.Hour)
	s.mu.Unlock()
	got = e.staleSources(now)
	if len(got) != 1 || !strings.Contains(got[s.url].Msg, "no successful update for 25h 0m") || !strings.Contains(got[s.url].Msg, "boom") {
		t.Fatalf("stale: %v", got)
	}
	// Long refresh intervals raise the threshold to 3 intervals.
	if _, err := e.update(func(c *config) error { c.RefreshMinutes = 1440; return nil }); err != nil {
		t.Fatal(err)
	}
	if len(e.staleSources(now)) != 0 {
		t.Fatal("25h old list is fine with a 24h interval (limit 72h)")
	}
}

type ntfyHit struct{ title, prio, auth, body string }

func ntfyServer(t *testing.T, status int) (*httptest.Server, func() []ntfyHit) {
	t.Helper()
	var mu sync.Mutex
	var hits []ntfyHit
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := new(strings.Builder)
		buf := make([]byte, 4096)
		n, _ := r.Body.Read(buf)
		b.Write(buf[:n])
		mu.Lock()
		hits = append(hits, ntfyHit{r.Header.Get("Title"), r.Header.Get("Priority"), r.Header.Get("Authorization"), b.String()})
		mu.Unlock()
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv, func() []ntfyHit { mu.Lock(); defer mu.Unlock(); return append([]ntfyHit(nil), hits...) }
}

func waitHits(t *testing.T, get func() []ntfyHit, n int) []ntfyHit {
	t.Helper()
	for i := 0; i < 100; i++ {
		if h := get(); len(h) >= n {
			return h
		}
		time.Sleep(20 * time.Millisecond)
	}
	return get()
}

func TestAlertsTransitionsAndIndependentChannels(t *testing.T) {
	e, s := staleEngine(t)
	srv, hits := ntfyServer(t, http.StatusOK)
	on := true
	if _, err := e.update(func(c *config) error {
		c.AlertNtfy, c.NtfyURL, c.NtfyToken, c.AlertBanner = true, srv.URL+"/topic", "tk_test", &on
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	e.started = now.Add(-2 * time.Hour)

	e.checkAlerts(now) // never loaded -> alert
	h := waitHits(t, hits, 1)
	if len(h) != 1 || h[0].title != "Data-Shield list out of date" || h[0].prio != "high" || h[0].auth != "Bearer tk_test" || strings.Contains(h[0].body, "secret") {
		t.Fatalf("alert hit = %+v", h)
	}
	e.checkAlerts(now) // still stale: no repeat
	time.Sleep(100 * time.Millisecond)
	if len(hits()) != 1 {
		t.Fatalf("repeated alert: %d hits", len(hits()))
	}

	s.mu.Lock()
	s.updated = now
	s.mu.Unlock()
	e.checkAlerts(now) // recovered
	h = waitHits(t, hits, 2)
	if len(h) != 2 || h[1].title != "Data-Shield list recovered" || h[1].prio != "default" {
		t.Fatalf("recovery hit = %+v", h)
	}

	// ntfy off, banner on: stale again produces no request.
	if _, err := e.update(func(c *config) error { c.AlertNtfy = false; return nil }); err != nil {
		t.Fatal(err)
	}
	s.mu.Lock()
	s.updated = now.Add(-30 * time.Hour)
	s.mu.Unlock()
	e.checkAlerts(now)
	time.Sleep(150 * time.Millisecond)
	if len(hits()) != 2 {
		t.Fatalf("ntfy disabled but %d hits", len(hits()))
	}
}

func TestSettingsAlertFieldsAndSecrecy(t *testing.T) {
	e := newTestEngine(t)
	srv, _ := ntfyServer(t, http.StatusOK)
	post := func(body string) int {
		rr := httptest.NewRecorder()
		e.settingsHandler(rr, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
		return rr.Code
	}
	if c := post(`{"alert_ntfy":true}`); c != http.StatusBadRequest {
		t.Fatalf("enabling ntfy without URL: %d", c)
	}
	if c := post(`{"ntfy_url":"ftp://x"}`); c != http.StatusBadRequest {
		t.Fatalf("bad ntfy URL: %d", c)
	}
	if c := post(`{"alert_ntfy":true,"ntfy_url":"` + srv.URL + `/t","ntfy_token":"tk_secret","alert_banner":false}`); c != http.StatusOK {
		t.Fatalf("valid settings: %d", c)
	}
	cfg := e.config()
	if !cfg.AlertNtfy || cfg.NtfyToken != "tk_secret" || cfg.bannerOn() {
		t.Fatalf("cfg = %+v", cfg)
	}
	rr := httptest.NewRecorder()
	e.statusHandler(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if strings.Contains(rr.Body.String(), "tk_secret") {
		t.Fatal("token leaked in status")
	}
	var st statusResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil || !st.NtfyTokenSet || st.AlertBanner || !st.AlertNtfy {
		t.Fatalf("status = %+v err=%v", st, err)
	}
	// Omitted alert fields leave everything unchanged; an empty token clears it.
	if c := post(`{}`); c != http.StatusOK || e.config().NtfyToken != "tk_secret" || !e.config().AlertNtfy {
		t.Fatalf("omitted fields changed the config")
	}
	if c := post(`{"ntfy_token":""}`); c != http.StatusOK || e.config().NtfyToken != "" {
		t.Fatal("token not cleared")
	}
	fi, err := os.Stat(e.path(configFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.json perms = %v, %v", fi.Mode().Perm(), err)
	}
}

func TestNtfyTestHandler(t *testing.T) {
	e := newTestEngine(t)
	call := func() int {
		rr := httptest.NewRecorder()
		e.ntfyTestHandler(rr, httptest.NewRequest(http.MethodPost, "/api/ntfy-test", nil))
		return rr.Code
	}
	if c := call(); c != http.StatusBadRequest {
		t.Fatalf("no URL: %d", c)
	}
	bad, _ := ntfyServer(t, http.StatusInternalServerError)
	e.update(func(c *config) error { c.NtfyURL = bad.URL; return nil })
	if c := call(); c != http.StatusBadGateway {
		t.Fatalf("server error must map to 502, got %d", c)
	}
	good, hits := ntfyServer(t, http.StatusOK)
	e.update(func(c *config) error { c.NtfyURL = good.URL; return nil })
	if c := call(); c != http.StatusOK {
		t.Fatalf("good server: code %d", c)
	}
	h := hits()
	if len(h) != 2 || !strings.HasPrefix(h[0].title, "[TEST] ") || !strings.HasPrefix(h[1].title, "[TEST] ") || h[0].prio != "default" || h[1].prio != "default" {
		t.Fatalf("test messages = %+v", h)
	}
	rr := httptest.NewRecorder()
	e.ntfyTestHandler(rr, httptest.NewRequest(http.MethodGet, "/api/ntfy-test", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET must be rejected, got %d", rr.Code)
	}
}

func TestNtfyTestUsesRealListData(t *testing.T) {
	e, s := staleEngine(t)
	srv, hits := ntfyServer(t, http.StatusOK)
	now := time.Now()
	s.mu.Lock()
	s.updated, s.lastErr = now.Add(-3*time.Hour-5*time.Minute), "boom"
	s.mu.Unlock()
	if _, err := e.update(func(c *config) error {
		c.NtfyURL = srv.URL
		c.AlertText = "{{LIST}} | {{AGE}} | {{ERROR}}"
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	rr := httptest.NewRecorder()
	e.ntfyTestHandler(rr, httptest.NewRequest(http.MethodPost, "/api/ntfy-test", nil))
	if rr.Code != http.StatusOK {
		t.Fatalf("code %d", rr.Code)
	}
	h := hits()
	if len(h) != 2 {
		t.Fatalf("hits = %+v", h)
	}
	if h[0].body != "https://lists.example/list.txt | 3h 5m | boom" {
		t.Fatalf("alert body = %q (must use the real list, age and error, without the query string)", h[0].body)
	}
	if !strings.HasPrefix(h[0].title, "[TEST] ") || !strings.HasPrefix(h[1].title, "[TEST] ") {
		t.Fatalf("titles = %q / %q", h[0].title, h[1].title)
	}
	if h[1].body != "https://lists.example/list.txt: updating again" {
		t.Fatalf("recover body = %q", h[1].body)
	}
}

func TestCustomAlertTexts(t *testing.T) {
	info := staleInfo{List: "https://l.example/x.txt", Age: 25*time.Hour + 3*time.Minute, Err: "boom", Msg: "default sentence"}
	title, text := alertTexts(config{}, info)
	if title != "Data-Shield list out of date" || text != "default sentence" {
		t.Fatalf("defaults: %q / %q", title, text)
	}
	cfg := config{AlertTitle: "Atención: lista caída", AlertText: "{{LIST}} lleva {{AGE}} sin actualizar ({{ERROR}})",
		RecoverTitle: "Lista OK", RecoverText: "{{LIST}} volvió"}
	title, text = alertTexts(cfg, info)
	if title != "Atención: lista caída" || text != "https://l.example/x.txt lleva 25h 3m sin actualizar (boom)" {
		t.Fatalf("custom: %q / %q", title, text)
	}
	title, text = recoverTexts(cfg, info.List)
	if title != "Lista OK" || text != "https://l.example/x.txt volvió" {
		t.Fatalf("recover: %q / %q", title, text)
	}
	if title, text = recoverTexts(config{}, "L"); title != "Data-Shield list recovered" || text != "L: updating again" {
		t.Fatalf("recover defaults: %q / %q", title, text)
	}
}

func TestHeaderSafeAndClip(t *testing.T) {
	if got := headerSafe("plain title"); got != "plain title" {
		t.Fatalf("ascii changed: %q", got)
	}
	got := headerSafe("Atención\r\nX-Evil: 1")
	if strings.ContainsAny(got, "\r\n") || !strings.HasPrefix(got, "=?UTF-8?") {
		t.Fatalf("not safe/encoded: %q", got)
	}
	dec, err := new(mime.WordDecoder).DecodeHeader(got)
	if err != nil || dec != "Atención  X-Evil: 1" {
		t.Fatalf("round trip = %q, %v", dec, err)
	}
	if clipRunes("ñññññ", 3) != "ñññ" {
		t.Fatal("clipRunes split a rune")
	}
}

func TestSettingsCustomTextsPersist(t *testing.T) {
	e := newTestEngine(t)
	post := func(body string) int {
		rr := httptest.NewRecorder()
		e.settingsHandler(rr, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
		return rr.Code
	}
	if c := post(`{"alert_text":"` + strings.Repeat("x", maxAlertTextRunes+1) + `"}`); c != http.StatusBadRequest {
		t.Fatalf("too long accepted: %d", c)
	}
	if c := post(`{"alert_title":"Aviso","alert_text":"{{LIST}} caída","recover_title":"OK","recover_text":"{{LIST}} ok"}`); c != http.StatusOK {
		t.Fatalf("save: %d", c)
	}
	// Omitted fields keep the texts; a restart (reload from disk) keeps them too.
	if c := post(`{}`); c != http.StatusOK {
		t.Fatal("empty save failed")
	}
	e2 := newEngine(e.dir)
	e2.load()
	c := e2.config()
	if c.AlertTitle != "Aviso" || c.AlertText != "{{LIST}} caída" || c.RecoverTitle != "OK" || c.RecoverText != "{{LIST}} ok" {
		t.Fatalf("texts not persisted: %+v", c)
	}
	if code := post(`{"alert_text":""}`); code != http.StatusOK || e.config().AlertText != "" || e.config().AlertTitle != "Aviso" {
		t.Fatal("empty string must reset only that text to the default")
	}
}

// Guards the "single source of truth" for alert variables: every declared variable must be
// substituted and must receive a non-empty value in the scopes where it is offered.
func TestAlertVarsDeclaredAndSubstituted(t *testing.T) {
	info := staleInfo{List: "L", Age: 90 * time.Minute, Err: "E"}
	av, rv := alertValues(info), recoverValues("L")
	var all []string
	for _, v := range alertVars {
		if v.Name == "" || v.Desc == "" || (!v.Alert && !v.Recover) {
			t.Fatalf("incomplete variable declaration: %+v", v)
		}
		if v.Alert && av[v.Name] == "" {
			t.Errorf("%s is offered for alerts but alertValues gives no value", v.Name)
		}
		if v.Recover && rv[v.Name] == "" {
			t.Errorf("%s is offered for recoveries but recoverValues gives no value", v.Name)
		}
		all = append(all, "{{"+v.Name+"}}")
	}
	if out := renderAlertText(strings.Join(all, " "), av); strings.Contains(out, "{{") {
		t.Fatalf("unsubstituted variable left: %q", out)
	}
	for name := range av {
		found := false
		for _, v := range alertVars {
			found = found || v.Name == name
		}
		if !found {
			t.Errorf("alertValues returns %s which is not declared in alertVars", name)
		}
	}
}

func TestStatusExposesAlertVars(t *testing.T) {
	e := newTestEngine(t)
	rr := httptest.NewRecorder()
	e.statusHandler(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var st statusResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil || len(st.AlertVars) != len(alertVars) || st.AlertVars[0].Name != "LIST" {
		t.Fatalf("alert_vars = %+v (%v)", st.AlertVars, err)
	}
}
