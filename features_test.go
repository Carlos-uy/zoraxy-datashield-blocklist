package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestStatsPersistAcrossRestart(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error { c.ManualBlocklist = []string{"8.8.8.8"}; return nil }); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < maxRecent+20; i++ {
		ip, reason, blocked := e.evaluate("8.8.8.8:1", http.Header{})
		if !blocked {
			t.Fatal("expected block")
		}
		e.recordBlock(ip, "h.example", "/p?secret=1", reason)
	}
	e.saveStats()

	e2 := newEngine(e.dir)
	e2.load()
	if got := e2.blocked.Load(); got != int64(maxRecent+20) {
		t.Fatalf("total after restart = %d", got)
	}
	rec := e2.recentBlocks()
	if len(rec) != maxRecent {
		t.Fatalf("recent after restart = %d, want %d", len(rec), maxRecent)
	}
	if rec[0].Path != "/p" {
		t.Fatalf("query string leaked/changed: %q", rec[0].Path)
	}
	top := e2.topIPs(5)
	if len(top) != 1 || top[0].IP != "8.8.8.8" || top[0].Count != int64(maxRecent+20) {
		t.Fatalf("top after restart = %+v", top)
	}
}

func TestLegacyStatsFileStillLoads(t *testing.T) {
	dir := t.TempDir()
	if err := writeFileAtomic(dir+"/"+statsFile, []byte(`{"blocked_total":42}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e := newEngine(dir)
	e.load()
	if e.blocked.Load() != 42 || len(e.recentBlocks()) != 0 {
		t.Fatalf("legacy stats not loaded: %d", e.blocked.Load())
	}
}

func TestCheckIPHandler(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error {
		c.ManualBlocklist = []string{"8.8.8.8"}
		c.Allowlist = []string{"9.9.9.9"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	check := func(q string) checkResponse {
		rr := httptest.NewRecorder()
		e.checkIPHandler(rr, httptest.NewRequest(http.MethodGet, "/api/check-ip?ip="+q, nil))
		var r checkResponse
		if err := json.Unmarshal(rr.Body.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	if r := check("8.8.8.8"); !r.Valid || !r.Manual || !r.Blocked {
		t.Fatalf("manual: %+v", r)
	}
	if r := check("9.9.9.9"); !r.Allowlisted || r.Blocked {
		t.Fatalf("allowlisted: %+v", r)
	}
	if r := check("192.168.1.5"); !r.Private || r.Blocked {
		t.Fatalf("private: %+v", r)
	}
	if r := check("1.1.1.1"); !r.Valid || r.Blocked || len(r.Lists) != 0 {
		t.Fatalf("clean: %+v", r)
	}
	if r := check("nope"); r.Valid {
		t.Fatalf("invalid accepted: %+v", r)
	}
	rr := httptest.NewRecorder()
	e.checkIPHandler(rr, httptest.NewRequest(http.MethodPost, "/api/check-ip?ip=1.1.1.1", nil))
	if rr.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST code = %d", rr.Code)
	}
}

func TestRenderBlockPage(t *testing.T) {
	out := string(renderBlockPage([]byte("IP={{IP}} H={{HOST}} T={{TIME}}"), "1.2.3.4", `a"><script>`, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)))
	if !strings.Contains(out, "IP=1.2.3.4") || !strings.Contains(out, "T=2026-01-02 03:04:05 UTC") {
		t.Fatalf("bad render: %s", out)
	}
	if strings.Contains(out, "<script>") {
		t.Fatalf("host not escaped: %s", out)
	}
	if got := string(renderBlockPage([]byte("<p>plain</p>"), "1.2.3.4", "h", time.Now())); got != "<p>plain</p>" {
		t.Fatalf("page without placeholders changed: %q", got)
	}
}

func TestBlockHandlerShowsClientIP(t *testing.T) {
	e := newTestEngine(t)
	req := httptest.NewRequest(http.MethodGet, "/block/", nil)
	req.Header.Set("X-Real-IP", "203.0.113.77")
	rr := httptest.NewRecorder()
	e.blockHandler(rr, req)
	if rr.Code != http.StatusForbidden || !strings.Contains(rr.Body.String(), "203.0.113.77") {
		t.Fatalf("code=%d body has no IP", rr.Code)
	}
	rr = httptest.NewRecorder()
	e.blockHandler(rr, httptest.NewRequest(http.MethodGet, "/block/", nil))
	if !strings.Contains(rr.Body.String(), "IP: -") {
		t.Fatal("missing IP should render as '-'")
	}
}
