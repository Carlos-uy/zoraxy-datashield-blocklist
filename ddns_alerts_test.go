package main

import (
	"context"
	"errors"
	"log"
	"net/http"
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

// logCapture redirects the standard logger for the duration of a test.
func logCapture(t *testing.T) *strings.Builder {
	t.Helper()
	var b strings.Builder
	log.SetOutput(&b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return &b
}

func TestAlertsLogTransitionsOnly(t *testing.T) {
	e, s := staleEngine(t)
	out := logCapture(t)
	now := time.Now()
	e.started = now.Add(-2 * time.Hour)

	e.checkAlerts(now) // never loaded -> alert
	if n := strings.Count(out.String(), "out of date"); n != 1 || strings.Contains(out.String(), "secret") {
		t.Fatalf("alert log = %q", out.String())
	}
	e.checkAlerts(now) // still stale: no repeat
	if n := strings.Count(out.String(), "out of date"); n != 1 {
		t.Fatalf("repeated alert: %q", out.String())
	}

	s.mu.Lock()
	s.updated = now
	s.mu.Unlock()
	e.checkAlerts(now) // recovered
	if !strings.Contains(out.String(), "recovered") {
		t.Fatalf("no recovery line: %q", out.String())
	}

	// Banner off: stale again logs nothing new.
	off := false
	if _, err := e.update(func(c *config) error { c.AlertBanner = &off; return nil }); err != nil {
		t.Fatal(err)
	}
	before := out.String()
	s.mu.Lock()
	s.updated = now.Add(-30 * time.Hour)
	s.mu.Unlock()
	e.checkAlerts(now)
	if out.String() != before {
		t.Fatalf("banner disabled but logged: %q", out.String())
	}
}
