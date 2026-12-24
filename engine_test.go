package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

// ---- ipset ----------------------------------------------------------------------------------

func TestParseEntry(t *testing.T) {
	good := map[string]string{
		"1.2.3.4":         "1.2.3.4",
		" 1.2.3.4 ":       "1.2.3.4",
		"::ffff:1.2.3.4":  "1.2.3.4", // IPv4-mapped is unmapped
		"2001:db8::1":     "2001:db8::1",
		"203.0.113.9/24":  "203.0.113.0/24", // masked
		"2001:db8::/32":   "2001:db8::/32",
		"198.51.100.1/32": "198.51.100.1",
	}
	for in, want := range good {
		p, err := parseEntry(in)
		if err != nil {
			t.Errorf("%q: unexpected error %v", in, err)
			continue
		}
		if got := canonical(p); got != want {
			t.Errorf("%q: canonical = %q, want %q", in, got, want)
		}
	}
	for _, in := range []string{"", "nope", "1.2.3", "0.0.0.0/0", "1.0.0.0/7", "::/0", "2001::/15", "fe80::1%eth0", "::ffff:1.2.3.0/120"} {
		if _, err := parseEntry(in); err == nil {
			t.Errorf("%q: expected error", in)
		}
	}
}

func TestIPSetContains(t *testing.T) {
	s := setFromEntries([]string{"8.8.8.8", "203.0.113.0/24", "198.51.100.128/25", "2001:db8::/32", "2001:4860::1"})
	for ip, want := range map[string]bool{
		"8.8.8.8":         true,
		"8.8.8.9":         false,
		"203.0.113.200":   true,
		"203.0.114.1":     false,
		"198.51.100.200":  true,
		"198.51.100.5":    false,
		"2001:db8:1::5":   true,
		"2001:db9::1":     false,
		"2001:4860::1":    true,
		"::ffff:8.8.8.8":  true, // mapped form still matches
		"::ffff:9.9.9.9":  false,
		"2001:4860::2":    false,
		"203.0.113.0":     true,
		"203.0.113.255":   true,
		"198.51.100.127":  false,
		"198.51.100.128":  true,
		"2001:db8:ffff::": true,
	} {
		if got := s.contains(netip.MustParseAddr(ip)); got != want {
			t.Errorf("contains(%s) = %v, want %v", ip, got, want)
		}
	}
	var nilSet *ipSet
	if nilSet.contains(netip.MustParseAddr("1.1.1.1")) || nilSet.size() != 0 {
		t.Error("nil set must be empty")
	}
}

func TestParseList(t *testing.T) {
	var b strings.Builder
	b.WriteString("# header\n\nnot-an-ip\n0.0.0.0/0\n2001:db8::1\n1.2.3.4 # trailing comment\n10.0.0.0/8\n")
	for i := 0; i < 1000; i++ {
		fmt.Fprintf(&b, "8.8.%d.%d\n", i/256, i%256)
	}
	set, err := parseList(strings.NewReader(b.String()))
	if err != nil {
		t.Fatal(err)
	}
	// 1000 IPv4 + 1.2.3.4 + 2001:db8::1 + 10.0.0.0/8; the junk lines and 0.0.0.0/0 are dropped.
	if got := set.size(); got != 1003 {
		t.Fatalf("size = %d, want 1003", got)
	}
	if set.contains(netip.MustParseAddr("100.1.1.1")) {
		t.Error("0.0.0.0/0 must not have been accepted")
	}
}

func TestIsPrivate(t *testing.T) {
	for ip, want := range map[string]bool{
		"10.1.2.3": true, "172.16.0.1": true, "192.168.1.1": true, "127.0.0.1": true,
		"169.254.1.1": true, "100.64.0.1": true, "::1": true, "fe80::1": true, "fd00::1": true,
		"8.8.8.8": false, "100.128.0.1": false, "2001:db8::1": false,
	} {
		if got := isPrivate(netip.MustParseAddr(ip)); got != want {
			t.Errorf("isPrivate(%s) = %v, want %v", ip, got, want)
		}
	}
}

// ---- client IP / decision -------------------------------------------------------------------

func hdr(kv ...string) http.Header {
	h := http.Header{}
	for i := 0; i+1 < len(kv); i += 2 {
		h.Add(kv[i], kv[i+1])
	}
	return h
}

func TestClientIP(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error {
		c.TrustedProxies = []string{"172.18.0.0/16", "198.41.0.0/16"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		remote string
		h      http.Header
		want   string
	}{
		{"direct client", "203.0.113.5:4000", nil, "203.0.113.5"},
		{"untrusted peer cannot spoof XFF", "203.0.113.5:4000", hdr("X-Forwarded-For", "1.2.3.4"), "203.0.113.5"},
		{"untrusted peer cannot spoof CF header", "203.0.113.5:4000", hdr("CF-Connecting-IP", "1.2.3.4"), "203.0.113.5"},
		{"trusted peer + CF header", "198.41.1.1:80", hdr("CF-Connecting-IP", "8.8.4.4"), "8.8.4.4"},
		{"trusted peer + XFF single", "172.18.0.2:80", hdr("X-Forwarded-For", "8.8.4.4"), "8.8.4.4"},
		{"XFF skips trusted hops", "172.18.0.2:80", hdr("X-Forwarded-For", "8.8.4.4, 172.18.0.9"), "8.8.4.4"},
		{"client-injected XFF prefix ignored", "172.18.0.2:80", hdr("X-Forwarded-For", "1.1.1.1, 8.8.4.4"), "8.8.4.4"},
		{"garbage hop falls back to peer", "172.18.0.2:80", hdr("X-Forwarded-For", "8.8.4.4, garbage"), "172.18.0.2"},
		{"trusted peer + X-Real-IP", "172.18.0.2:80", hdr("X-Real-IP", "8.8.4.4"), "8.8.4.4"},
		{"trusted peer, no headers", "172.18.0.2:80", nil, "172.18.0.2"},
		{"ipv6 mapped peer", "[::ffff:203.0.113.5]:4000", nil, "203.0.113.5"},
	}
	for _, c := range cases {
		got, ok := e.clientIP(c.remote, c.h)
		if !ok || got.String() != c.want {
			t.Errorf("%s: got %v (ok=%v), want %s", c.name, got, ok, c.want)
		}
	}
	if _, ok := e.clientIP("not an address", nil); ok {
		t.Error("garbage remote address must be rejected")
	}
}

func TestEvaluate(t *testing.T) {
	e := newTestEngine(t)
	s := &source{url: "test://list"}
	s.set.Store(setFromEntries([]string{"8.8.8.8", "203.0.113.0/24", "2001:db8::/32", "192.168.1.50", "9.9.9.9"}))
	e.sources.Store(&[]*source{s})
	if _, err := e.update(func(c *config) error {
		c.Allowlist = []string{"9.9.9.9", "203.0.113.77"}
		c.ManualBlocklist = []string{"4.4.4.4"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Inject a prebuilt source (update() would otherwise reset the sources to the configured URLs).
	e.sources.Store(&[]*source{s})

	for _, c := range []struct {
		remote  string
		blocked bool
		reason  string
	}{
		{"8.8.8.8:1", true, "list"},
		{"203.0.113.9:1", true, "list"},
		{"[2001:db8::9]:1", true, "list"},
		{"4.4.4.4:1", true, "manual"},
		{"9.9.9.9:1", false, ""},       // allowlist wins over list
		{"203.0.113.77:1", false, ""},  // allowlisted inside a blocked CIDR
		{"192.168.1.50:1", false, ""},  // private ranges are never blocked
		{"1.1.1.1:1", false, ""},       // not listed
		{"[2001:db9::1]:1", false, ""}, // IPv6 not listed
	} {
		_, reason, blocked := e.evaluate(c.remote, nil)
		if blocked != c.blocked || reason != c.reason {
			t.Errorf("%s: blocked=%v reason=%q, want blocked=%v reason=%q", c.remote, blocked, reason, c.blocked, c.reason)
		}
	}
}

func TestEvaluateUsesRealClientBehindTrustedProxy(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error {
		c.TrustedProxies = []string{"172.18.0.0/16"}
		c.ManualBlocklist = []string{"8.8.4.4"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	// Peer is a private (never blocked) proxy address, but the forwarded client is blocked.
	if _, _, blocked := e.evaluate("172.18.0.2:80", hdr("X-Forwarded-For", "8.8.4.4")); !blocked {
		t.Fatal("client behind trusted proxy should be blocked")
	}
	// Same header from an untrusted peer is ignored.
	if _, _, blocked := e.evaluate("1.1.1.1:80", hdr("X-Forwarded-For", "8.8.4.4")); blocked {
		t.Fatal("spoofed XFF from untrusted peer must be ignored")
	}
}

// ---- download / refresh ---------------------------------------------------------------------

func listBody(prefix string, n int) string {
	var b strings.Builder
	for i := 0; i < n; i++ {
		fmt.Fprintf(&b, "%s.%d.%d\n", prefix, i/256, i%256)
	}
	return b.String()
}

func engineWithURLs(t *testing.T, minValid int, urls ...string) *engine {
	t.Helper()
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error {
		c.BlocklistURLs = urls
		c.MinValidEntries = minValid
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

func TestRefreshCachesAndRestoresAfterRestart(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, listBody("45.1", 50))
	}))
	defer srv.Close()

	e := engineWithURLs(t, 10, srv.URL+"/list.txt")
	if err := e.refreshAll(false); err != nil {
		t.Fatal(err)
	}
	if _, _, blocked := e.evaluate("45.1.0.7:1", nil); !blocked {
		t.Fatal("IP from downloaded list should be blocked")
	}

	// Simulate a restart with the network down: the on-disk cache must protect immediately.
	persistConfig(t, e)
	srv.Close()
	e2 := newEngine(e.dir)
	e2.load()
	if _, _, blocked := e2.evaluate("45.1.0.7:1", nil); !blocked {
		t.Fatal("cached list not loaded after restart")
	}
	if err := e2.refreshAll(false); err == nil {
		t.Fatal("refresh against a dead server should report an error")
	}
	if _, _, blocked := e2.evaluate("45.1.0.7:1", nil); !blocked {
		t.Fatal("failed refresh must keep the cached list active")
	}
}

func TestRefreshUsesETagAndForceDownloadsAgain(t *testing.T) {
	var full, notModified atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			notModified.Add(1)
			w.WriteHeader(http.StatusNotModified)
			return
		}
		full.Add(1)
		w.Header().Set("ETag", `"v1"`)
		fmt.Fprint(w, listBody("45.2", 30))
	}))
	defer srv.Close()

	e := engineWithURLs(t, 10, srv.URL+"/list.txt")
	for i := 0; i < 3; i++ {
		if err := e.refreshAll(false); err != nil {
			t.Fatal(err)
		}
	}
	if full.Load() != 1 || notModified.Load() != 2 {
		t.Fatalf("full=%d notModified=%d, want 1 and 2", full.Load(), notModified.Load())
	}
	if err := e.refreshAll(true); err != nil {
		t.Fatal(err)
	}
	if full.Load() != 2 {
		t.Fatalf("forced refresh should download again: full=%d", full.Load())
	}
}

func TestRefreshRejectsBadBodiesAndKeepsPreviousList(t *testing.T) {
	var mode atomic.Value
	mode.Store("good")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load().(string) {
		case "good":
			fmt.Fprint(w, listBody("45.3", 30))
		case "html":
			fmt.Fprint(w, "<html>404: Not Found</html>\n")
		case "few":
			fmt.Fprint(w, "1.2.3.4\n5.6.7.8\n")
		case "empty":
		case "500":
			http.Error(w, "boom", http.StatusInternalServerError)
		}
	}))
	defer srv.Close()

	e := engineWithURLs(t, 10, srv.URL+"/list.txt")
	if err := e.refreshAll(true); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"html", "few", "empty", "500"} {
		mode.Store(m)
		if err := e.refreshAll(true); err == nil {
			t.Errorf("%s: expected refresh error", m)
		}
		if _, _, blocked := e.evaluate("45.3.0.1:1", nil); !blocked {
			t.Errorf("%s: previous list must stay active", m)
		}
	}
	if st := (*e.sources.Load())[0]; st.lastErr == "" {
		t.Error("lastErr should be recorded for the UI")
	}
}

func TestRefreshFallsBackToMirror(t *testing.T) {
	mirror := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, listBody("45.4", 30))
	}))
	defer mirror.Close()
	primary := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NotFound(w, r)
	}))
	defer primary.Close()

	e := engineWithURLs(t, 10, primary.URL+"/list.txt")
	s := (*e.sources.Load())[0]
	s.mirrors = []string{mirror.URL + "/mirror.txt"}
	if err := e.refreshAll(true); err != nil {
		t.Fatalf("mirror should rescue the refresh: %v", err)
	}
	if _, _, blocked := e.evaluate("45.4.0.3:1", nil); !blocked {
		t.Fatal("list from mirror not loaded")
	}
	if !strings.HasPrefix(s.active, mirror.URL) {
		t.Fatalf("active URL = %q, want the mirror", s.active)
	}
}

func TestMultipleSourcesAreCombinedAndFailuresIsolated(t *testing.T) {
	a := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, listBody("45.5", 20)) }))
	defer a.Close()
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "x", 503) }))
	defer bad.Close()
	b := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "45.6.0.0/16\n"+listBody("45.7", 20)) }))
	defer b.Close()

	e := engineWithURLs(t, 10, a.URL+"/a", bad.URL+"/bad", b.URL+"/b")
	if err := e.refreshAll(true); err != nil {
		t.Fatalf("one healthy source is enough: %v", err)
	}
	for _, ip := range []string{"45.5.0.2:1", "45.6.200.9:1", "45.7.0.4:1"} {
		if _, _, blocked := e.evaluate(ip, nil); !blocked {
			t.Errorf("%s should be blocked by the combined sources", ip)
		}
	}
}

func TestRefreshMaxBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		chunk := strings.Repeat("# padding padding padding padding padding padding\n", 1024)
		for i := 0; i < (maxListBytes/len(chunk))+2; i++ {
			fmt.Fprint(w, chunk)
		}
	}))
	defer srv.Close()
	e := engineWithURLs(t, 1, srv.URL+"/huge")
	if err := e.refreshAll(true); err == nil || !strings.Contains(err.Error(), "larger than") {
		t.Fatalf("oversized list must be rejected, got %v", err)
	}
}

func TestRedactURL(t *testing.T) {
	if got := redactURL("https://user:pw@example.com/feed.txt?token=abc"); got != "https://example.com/feed.txt" {
		t.Fatalf("redactURL leaked data: %q", got)
	}
}
