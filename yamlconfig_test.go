package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func writeConfig(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

// sameConfig compares two configurations; an unset alert_banner and an explicit true are the same.
func sameConfig(a, b config) bool {
	for _, c := range []*config{&a, &b} {
		v := c.bannerOn()
		c.AlertBanner = &v
	}
	return reflect.DeepEqual(a, b)
}

func loadFrom(t *testing.T, dir string) *engine {
	t.Helper()
	e := newEngine(dir)
	e.load()
	return e
}

func TestYAMLConfigIsLoadedAndNormalized(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, configFile, `
blocklist_urls: ["http://127.0.0.1:1/list.txt"]
refresh_minutes: 30
min_valid_entries: 5
trusted_proxies: ["10.0.0.0/8"]
allowlist: ["Home.Example.com", "203.0.113.7"]
manual_blocklist: ["198.51.100.0/24"]
block_page_url: " https://blocked.example.com/locked.php "
alert_banner: false
`)
	e := loadFrom(t, dir)
	c := e.config()
	if len(c.BlocklistURLs) != 1 || c.RefreshMinutes != 30 || c.MinValidEntries != 5 || len(c.TrustedProxies) != 1 {
		t.Fatalf("cfg = %+v", c)
	}
	if !reflect.DeepEqual(c.Allowlist, []string{"home.example.com", "203.0.113.7"}) {
		t.Fatalf("allowlist = %v", c.Allowlist)
	}
	if c.BlockPageURL != "https://blocked.example.com/locked.php" || c.bannerOn() {
		t.Fatalf("cfg = %+v", c)
	}
	if e.cfgErr != "" || len(e.cfgWarnings) != 0 {
		t.Fatalf("unexpected problems: %q %v", e.cfgErr, e.cfgWarnings)
	}
}

func TestYAMLInvalidEntriesAreDroppedAndReported(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, configFile, `
blocklist_urls: ["ftp://example.com/l"]
refresh_minutes: 1
trusted_proxies: ["0.0.0.0/0", "10.0.0.0/8"]
allowlist: ["not_a_host", "home.example.com"]
manual_blocklist: ["home.example.com", "1.2.3.4"]
block_page_url: "javascript:alert(1)"
block_page_file: secrets.txt
`)
	e := loadFrom(t, dir)
	c := e.config()
	if len(c.BlocklistURLs) != 1 || c.BlocklistURLs[0] != defaultURL || c.RefreshMinutes != minRefreshMinutes {
		t.Fatalf("defaults not restored: %+v", c)
	}
	if !reflect.DeepEqual(c.TrustedProxies, []string{"10.0.0.0/8"}) ||
		!reflect.DeepEqual(c.Allowlist, []string{"home.example.com"}) ||
		!reflect.DeepEqual(c.ManualBlocklist, []string{"1.2.3.4"}) { // host names only belong in the allowlist
		t.Fatalf("lists = %v %v %v", c.TrustedProxies, c.Allowlist, c.ManualBlocklist)
	}
	if c.BlockPageURL != "" || c.BlockPageFile != "" {
		t.Fatalf("invalid values survived: %+v", c)
	}
	joined := strings.Join(e.cfgWarnings, "\n")
	for _, want := range []string{"blocklist_urls", "refresh_minutes", "trusted_proxies", "allowlist", "manual_blocklist", "block_page_url", "block_page_file"} {
		if !strings.Contains(joined, want) {
			t.Errorf("no warning for %s in:\n%s", want, joined)
		}
	}
}

func TestInvalidYAMLFallsBackToDefaultsAndIsReported(t *testing.T) {
	for name, body := range map[string]string{
		"syntax":      "blocklist_urls: [",
		"unknown key": "blok_page_url: \"https://x.example.com/\"\n",
	} {
		dir := t.TempDir()
		writeConfig(t, dir, configFile, body)
		e := loadFrom(t, dir)
		if got := e.config().BlocklistURLs; len(got) != 1 || got[0] != defaultURL {
			t.Errorf("%s: expected default URL, got %v", name, got)
		}
		if e.cfgErr == "" {
			t.Errorf("%s: error not reported", name)
		}
		if b, _ := os.ReadFile(filepath.Join(dir, configFile)); string(b) != body {
			t.Errorf("%s: the broken file must not be overwritten", name)
		}
	}
}

func TestEmptyYAMLIsTheDefaultConfiguration(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, configFile, "# nothing here\n")
	e := loadFrom(t, dir)
	if e.cfgErr != "" || e.config().RefreshMinutes != defaultRefreshMinutes {
		t.Fatalf("err=%q cfg=%+v", e.cfgErr, e.config())
	}
}

func TestMissingConfigWritesACommentedDefault(t *testing.T) {
	dir := t.TempDir()
	e := loadFrom(t, dir)
	b, err := os.ReadFile(filepath.Join(dir, configFile))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "# ") || !strings.Contains(string(b), "block_page_url:") || !strings.Contains(string(b), defaultURL) {
		t.Fatalf("default file lacks comments or options:\n%s", b)
	}
	if fi, _ := os.Stat(filepath.Join(dir, configFile)); fi.Mode().Perm() != 0o600 {
		t.Fatalf("perms = %v", fi.Mode().Perm())
	}
	// The generated file is itself a valid configuration.
	e2 := loadFrom(t, dir)
	if e2.cfgErr != "" || len(e2.cfgWarnings) != 0 || !sameConfig(e.config(), e2.config()) {
		t.Fatalf("generated file does not round-trip: %q %v", e2.cfgErr, e2.cfgWarnings)
	}
}

func TestRenderedConfigRoundTrips(t *testing.T) {
	c := config{
		BlocklistURLs:  []string{"https://a.example.com/l.txt?x=1&y=2", "https://b.example.com/l.txt"},
		RefreshMinutes: 45, MinValidEntries: 77,
		TrustedProxies: []string{"10.0.0.0/8"}, Allowlist: []string{"203.0.113.7", "home.example.com"},
		ManualBlocklist: []string{"198.51.100.0/24"}, ManualBlocklistFile: "lists/manual.txt", AllowlistFile: "/srv/allow.txt", BlockPageFile: "pages/b.html", BlockPageURL: "https://blocked.example.com/p.php?x=1",
	}
	off := false
	c.AlertBanner = &off
	c.normalize()
	dir := t.TempDir()
	writeConfig(t, dir, configFile, string(renderConfig(c)))
	got := loadFrom(t, dir)
	if got.cfgErr != "" || len(got.cfgWarnings) != 0 {
		t.Fatalf("problems: %q %v", got.cfgErr, got.cfgWarnings)
	}
	if !reflect.DeepEqual(got.config(), c) {
		t.Fatalf("round trip differs:\n got %+v\nwant %+v", got.config(), c)
	}
}

func TestLegacyJSONIsMigratedOnceAndLeftAlone(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"blocklist_url":"https://example.com/list.txt","allowlist":["203.0.113.7"],"manual_blocklist":["1.2.3.4"],"ntfy_url":"https://ntfy.example.com/t","ntfy_token":"tk_secret","alert_ntfy":true,"block_page_file":"b.html"}`
	writeConfig(t, dir, legacyConfigFile, legacy)
	e := loadFrom(t, dir)
	c := e.config()
	if len(c.BlocklistURLs) != 1 || c.BlocklistURLs[0] != "https://example.com/list.txt" || c.BlocklistURL != "" {
		t.Fatalf("legacy blocklist_url not migrated: %+v", c)
	}
	if !e.cfgMigrated || !e.cfgLegacy {
		t.Fatalf("flags: migrated=%v legacy=%v", e.cfgMigrated, e.cfgLegacy)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, legacyConfigFile)); string(b) != legacy {
		t.Fatal("config.json must not be modified")
	}
	fi, err := os.Stat(filepath.Join(dir, configFile))
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("config.yaml perms = %v, %v", fi.Mode().Perm(), err)
	}
	// Second start: config.yaml wins, same content, no new migration, still flagged as legacy leftover.
	e2 := loadFrom(t, dir)
	if e2.cfgMigrated || !e2.cfgLegacy || !sameConfig(e2.config(), c) {
		t.Fatalf("second start: migrated=%v legacy=%v cfg=%+v", e2.cfgMigrated, e2.cfgLegacy, e2.config())
	}
	if c2 := e2.config(); c2.BlockPageFile != "b.html" {
		t.Fatalf("settings lost in migration: %+v", c2)
	}
	// Edits to config.json after the migration are ignored.
	writeConfig(t, dir, legacyConfigFile, `{"manual_blocklist":["9.9.9.9"]}`)
	if loadFrom(t, dir).config().ManualBlocklist[0] != "1.2.3.4" {
		t.Fatal("config.json is read again after the migration")
	}
}

func TestStatusShowsTheConfiguration(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, configFile, `
block_page_url: "https://blocked.example.com/locked.php"
allowlist: ["203.0.113.7"]
`)
	e := loadFrom(t, dir)
	rr := httptest.NewRecorder()
	e.statusHandler(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var st statusResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st.BlockPageURL != "https://blocked.example.com/locked.php" || st.ConfigFile != configFile || len(st.Allowlist) != 1 {
		t.Fatalf("status = %+v", st)
	}
}

func TestTheWebPageCannotChangeTheConfiguration(t *testing.T) {
	// The old write endpoints are gone from the plugin's API surface.
	for _, name := range []string{"/api/settings", "/api/add-ip", "/api/remove-ip", "/api/allow-add", "/api/allow-remove"} {
		b, err := os.ReadFile("main.go")
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), `"`+name+`"`) {
			t.Errorf("%s is still registered", name)
		}
	}
}

func TestValidBlockPageURL(t *testing.T) {
	for _, ok := range []string{"https://blocked.example.com/locked.php", "http://192.0.2.10:8080/x?a=1", "https://[2001:db8::1]/p"} {
		if err := validBlockPageURL(ok); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "ftp://example.com/", "javascript:alert(1)", "//example.com/x", "/locked.php", "https://", "https://user:pw@example.com/", "https://example.com/#frag", "https://example.com/" + strings.Repeat("a", maxBlockPageURLLength)} {
		if validBlockPageURL(bad) == nil {
			t.Errorf("%q accepted", clip(bad, 40))
		}
	}
}

func TestRedirectTargetAddsTheDetails(t *testing.T) {
	at := time.Date(2026, 12, 24, 3, 9, 22, 0, time.UTC)
	got, ok := redirectTarget("https://blocked.example.com/locked.php?lang=es", "203.0.113.7", "app.example.com", "list", at)
	if !ok {
		t.Fatal("not ok")
	}
	want := "https://blocked.example.com/locked.php?host=app.example.com&ip=203.0.113.7&lang=es&reason=list&time=2026-12-24T03%3A09%3A22Z"
	if got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
	if got, _ := redirectTarget("https://blocked.example.com/p", "", "", "", at); got != "https://blocked.example.com/p?time=2026-12-24T03%3A09%3A22Z" {
		t.Fatalf("empty values must be left out: %s", got)
	}
	if _, ok := redirectTarget("javascript:alert(1)", "1.1.1.1", "h", "list", at); ok {
		t.Fatal("invalid base accepted")
	}
}

func TestSameHost(t *testing.T) {
	for _, c := range []struct {
		base, host string
		want       bool
	}{
		{"https://blocked.example.com/x", "blocked.example.com", true},
		{"https://blocked.example.com/x", "BLOCKED.example.com:8443", true},
		{"https://[2001:db8::1]/x", "[2001:db8::1]:443", true},
		{"https://blocked.example.com/x", "app.example.com", false},
		{"https://blocked.example.com/x", "evil-blocked.example.com", false},
	} {
		if got := sameHost(c.base, c.host); got != c.want {
			t.Errorf("sameHost(%q,%q) = %v", c.base, c.host, got)
		}
	}
}

func TestBlockHandlerRedirectsToTheConfiguredPage(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error { c.BlockPageURL = "https://blocked.example.com/locked.php"; return nil }); err != nil {
		t.Fatal(err)
	}
	e.pend.put("req-1", blockInfo{IP: "203.0.113.7", Reason: "list"})
	req := httptest.NewRequest(http.MethodGet, "/block/", nil)
	req.Host = "app.example.com"
	req.Header.Set("X-Zoraxy-RequestID", "req-1")
	rec := httptest.NewRecorder()
	e.blockHandler(rec, req)
	if rec.Code != http.StatusFound || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("status %d headers %v", rec.Code, rec.Header())
	}
	loc := rec.Header().Get("Location")
	for _, want := range []string{"https://blocked.example.com/locked.php?", "ip=203.0.113.7", "host=app.example.com", "reason=list", "time="} {
		if !strings.Contains(loc, want) {
			t.Errorf("Location %q lacks %q", loc, want)
		}
	}
	// The hand-over is consumed: a second block without a sniff shows no IP/reason but still redirects.
	req2 := httptest.NewRequest(http.MethodGet, "/block/", nil)
	req2.Host = "app.example.com"
	req2.Header.Set("X-Zoraxy-RequestID", "req-1")
	rec2 := httptest.NewRecorder()
	e.blockHandler(rec2, req2)
	if rec2.Code != http.StatusFound || strings.Contains(rec2.Header().Get("Location"), "ip=") {
		t.Fatalf("second take: %d %s", rec2.Code, rec2.Header().Get("Location"))
	}
}

func TestBlockHandlerDoesNotRedirectToItself(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error { c.BlockPageURL = "https://blocked.example.com/locked.php"; return nil }); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/block/", nil)
	req.Host = "blocked.example.com"
	rec := httptest.NewRecorder()
	e.blockHandler(rec, req)
	if rec.Code != http.StatusForbidden || rec.Header().Get("Location") != "" {
		t.Fatalf("loop not prevented: %d %v", rec.Code, rec.Header())
	}
}

func TestBlockHandlerWithoutURLServesThePageWithTheSniffedIP(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	e.pend.put("req-2", blockInfo{IP: "198.51.100.9", Reason: "manual"})
	req := httptest.NewRequest(http.MethodGet, "/block/", nil)
	req.Host = "app.example.com"
	req.Header.Set("X-Zoraxy-RequestID", "req-2")
	rec := httptest.NewRecorder()
	e.blockHandler(rec, req)
	if rec.Code != http.StatusForbidden || !strings.Contains(rec.Body.String(), "198.51.100.9") {
		t.Fatalf("%d %q", rec.Code, clip(rec.Body.String(), 200))
	}
}

func TestPendingExpiresAndIsBounded(t *testing.T) {
	p := newPending()
	now := time.Now()
	p.now = func() time.Time { return now }
	p.put("a", blockInfo{IP: "1.1.1.1"})
	p.put("", blockInfo{IP: "ignored"})
	if _, ok := p.take(""); ok {
		t.Fatal("empty id")
	}
	now = now.Add(pendingTTL + time.Second)
	if _, ok := p.take("a"); ok {
		t.Fatal("expired entry returned")
	}
	for i := 0; i < pendingMax+50; i++ {
		p.put(time.Duration(i).String(), blockInfo{})
	}
	if len(p.entries) > pendingMax {
		t.Fatalf("store grew to %d", len(p.entries))
	}
}
