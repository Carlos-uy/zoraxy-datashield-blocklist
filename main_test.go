package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	plugin "github.com/yax/zoraxy-datashield-blocklist/mod/zoraxy_plugin"
)

func newTestEngine(t *testing.T) *engine {
	t.Helper()
	e := newEngine(t.TempDir())
	e.load()
	return e
}

func TestSniffHandler(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error {
		c.ManualBlocklist = []string{"8.8.8.8"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := func(remote string) *plugin.DynamicSniffForwardRequest {
		return &plugin.DynamicSniffForwardRequest{RemoteAddr: remote, Hostname: "example.com", RequestURI: "/login?token=secret"}
	}
	if got := e.sniffHandler(req("8.8.8.8:1234")); got != plugin.SniffResultAccept {
		t.Fatalf("blocked IP: got %v, want Accept", got)
	}
	if got := e.sniffHandler(req("1.1.1.1:1234")); got != plugin.SniffResultSkip {
		t.Fatalf("clean IP: got %v, want Skip", got)
	}
	if got := e.sniffHandler(req("garbage")); got != plugin.SniffResultSkip {
		t.Fatalf("unparseable address: got %v, want Skip", got)
	}
	if e.blocked.Load() != 1 {
		t.Fatalf("blocked counter = %d, want 1", e.blocked.Load())
	}
	ev := e.recentBlocks()
	if len(ev) != 1 || ev[0].IP != "8.8.8.8" || ev[0].Path != "/login" || ev[0].Reason != "manual" {
		t.Fatalf("unexpected recent blocks: %+v", ev)
	}
}

func TestListHandlersPersistAndRequirePost(t *testing.T) {
	e := newTestEngine(t)
	add := e.listHandler(func(c *config) *[]string { return &c.ManualBlocklist }, true, false)
	remove := e.listHandler(func(c *config) *[]string { return &c.ManualBlocklist }, false, false)

	do := func(h http.HandlerFunc, method, query string) int {
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(method, "/api/x?ip="+query, nil))
		return rec.Code
	}
	if code := do(add, http.MethodGet, "9.9.9.9"); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET add: got %d, want 405", code)
	}
	if code := do(add, http.MethodPost, "9.9.9.9"); code != http.StatusOK {
		t.Fatalf("POST add: got %d", code)
	}
	if code := do(add, http.MethodPost, "203.0.113.0/24"); code != http.StatusOK {
		t.Fatalf("POST add CIDR: got %d", code)
	}
	if code := do(add, http.MethodPost, "0.0.0.0/0"); code != http.StatusBadRequest {
		t.Fatalf("POST add 0.0.0.0/0: got %d, want 400", code)
	}
	if code := do(add, http.MethodPost, "nope"); code != http.StatusBadRequest {
		t.Fatalf("POST add invalid: got %d, want 400", code)
	}

	// A fresh engine in the same directory must see the manual entries (persistence across restarts).
	e2 := newEngine(e.dir)
	e2.load()
	if _, _, blocked := e2.evaluate("9.9.9.9:1", nil); !blocked {
		t.Fatal("manual IP lost after restart")
	}
	if _, _, blocked := e2.evaluate("203.0.113.77:1", nil); !blocked {
		t.Fatal("manual CIDR lost after restart")
	}

	if code := do(remove, http.MethodPost, "9.9.9.9"); code != http.StatusOK {
		t.Fatalf("POST remove: got %d", code)
	}
	if _, _, blocked := e.evaluate("9.9.9.9:1", nil); blocked {
		t.Fatal("IP still blocked after remove")
	}
}

func TestSettingsHandlerValidation(t *testing.T) {
	e := newTestEngine(t)
	post := func(body string) int {
		rec := httptest.NewRecorder()
		e.settingsHandler(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
		return rec.Code
	}
	for name, body := range map[string]string{
		"bad json":         `{`,
		"bad url":          `{"blocklist_urls":["ftp://example.com/l"]}`,
		"interval too low": `{"refresh_minutes":1}`,
		"broad proxy":      `{"trusted_proxies":["0.0.0.0/0"]}`,
		"bad proxy":        `{"trusted_proxies":["not-an-ip"]}`,
	} {
		if code := post(body); code != http.StatusBadRequest {
			t.Errorf("%s: got %d, want 400", name, code)
		}
	}
	if code := post(`{"blocklist_urls":["http://127.0.0.1:1/list.txt"],"refresh_minutes":30,"trusted_proxies":["10.0.0.0/8"]}`); code != http.StatusOK {
		t.Fatalf("valid settings: got %d", code)
	}
	c := e.config()
	if len(c.BlocklistURLs) != 1 || c.RefreshMinutes != 30 || len(c.TrustedProxies) != 1 {
		t.Fatalf("settings not applied: %+v", c)
	}
	// An empty URL list resets to the default list.
	if code := post(`{"blocklist_urls":[]}`); code != http.StatusOK {
		t.Fatalf("reset: got %d", code)
	}
	if got := e.config().BlocklistURLs; len(got) != 1 || got[0] != defaultURL {
		t.Fatalf("reset did not restore default URL: %v", got)
	}
}

func TestLegacyConfigMigration(t *testing.T) {
	dir := t.TempDir()
	legacy := `{"blocklist_url":"https://example.com/list.txt"}`
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte(legacy), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEngine(dir)
	e.load()
	c := e.config()
	if len(c.BlocklistURLs) != 1 || c.BlocklistURLs[0] != "https://example.com/list.txt" || c.BlocklistURL != "" {
		t.Fatalf("legacy blocklist_url not migrated: %+v", c)
	}
	if c.RefreshMinutes != defaultRefreshMinutes || c.MinValidEntries != defaultMinValid {
		t.Fatalf("defaults not applied: %+v", c)
	}
}

func TestInvalidConfigFallsBackToDefaults(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, configFile), []byte("{not json"), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEngine(dir)
	e.load()
	if got := e.config().BlocklistURLs; len(got) != 1 || got[0] != defaultURL {
		t.Fatalf("expected default URL, got %v", got)
	}
}
