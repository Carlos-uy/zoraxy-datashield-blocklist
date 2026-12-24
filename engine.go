package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	userAgent    = "zoraxy-datashield-blocklist"
	maxListBytes = 32 << 20 // refuse list downloads larger than 32 MiB
	maxRecent    = 100      // recent block events kept (and persisted)
	maxTopIPs    = 2000     // distinct IPs tracked for the "top blocked" view
	maxSavedTop  = 500      // top IPs persisted in stats.json
	statsFile    = "stats.json"
)

var errRefreshBusy = errors.New("a refresh is already running")

// source is one configured blocklist URL together with its last good data.
type source struct {
	url     string
	mirrors []string
	set     atomic.Pointer[ipSet]

	mu      sync.Mutex // guards the fields below
	etag    string
	etagURL string
	updated time.Time
	lastErr string
	active  string // URL that served the current data (primary or a mirror)
}

type blockEvent struct {
	Time   time.Time `json:"time"`
	IP     string    `json:"ip"`
	Host   string    `json:"host"`
	Path   string    `json:"path"`
	Reason string    `json:"reason"` // "list" or "manual"
}

type topIP struct {
	IP    string `json:"ip"`
	Count int64  `json:"count"`
}

// engine holds all plugin state. Hot-path lookups are lock-free (atomic pointers to immutable sets).
type engine struct {
	dir    string
	client *http.Client

	cfgMu sync.RWMutex
	cfg   config

	sources atomic.Pointer[[]*source]
	manual  atomic.Pointer[ipSet]
	allow   atomic.Pointer[ipSet]
	trusted atomic.Pointer[ipSet]

	refreshMu  sync.Mutex
	reschedule chan struct{}

	page *blockPage
	pend *pending

	manualFile *userList // manual_blocklist_file
	allowFile  *userList // allowlist_file

	// What loadConfig found (read once at start; the file is only read at start).
	cfgErr      string
	cfgWarnings []string
	cfgMigrated bool
	cfgLegacy   bool

	started    time.Time
	alertMu    sync.Mutex
	alerted    map[string]staleInfo  // stale sources already announced
	allowDyn   atomic.Pointer[ipSet] // addresses the allowlist host names currently resolve to
	allowHosts atomic.Pointer[[]string]
	dnsMu      sync.Mutex
	dns        map[string]*hostState
	resolveNow chan struct{}
	lookup     func(ctx context.Context, host string) ([]netip.Addr, error)

	blocked    atomic.Int64
	statsDirty atomic.Bool
	statsMu    sync.Mutex
	recent     []blockEvent
	top        map[netip.Addr]int64
}

func newEngine(dir string) *engine {
	e := &engine{
		dir:        dir,
		client:     &http.Client{Timeout: 60 * time.Second},
		reschedule: make(chan struct{}, 1),
		top:        map[netip.Addr]int64{},
		started:    time.Now(),
		alerted:    map[string]staleInfo{},
		dns:        map[string]*hostState{},
		resolveNow: make(chan struct{}, 1),
		lookup:     defaultLookup,
	}
	e.page = newBlockPage(e)
	e.pend = newPending()
	e.manualFile = newUserList("manual_blocklist_file", false, manualFileHeader)
	e.allowFile = newUserList("allowlist_file", true, allowFileHeader)
	empty := []*source{}
	e.sources.Store(&empty)
	e.manual.Store(newIPSet(0))
	e.allow.Store(newIPSet(0))
	e.trusted.Store(newIPSet(0))
	return e
}

func (e *engine) path(parts ...string) string {
	return filepath.Join(append([]string{e.dir}, parts...)...)
}

// load reads config, cached lists and stats from disk. Nothing here needs the network, so the
// plugin protects from the first request even if the first download fails.
func (e *engine) load() {
	res := loadConfig(e.dir)
	c := res.cfg
	if res.err != nil {
		log.Printf("[datashield] %v: using the default configuration until it is fixed", res.err)
		e.cfgErr = res.err.Error()
	}
	for _, w := range res.warnings {
		log.Printf("[datashield] %s: %s", configFile, w)
	}
	if res.migrated {
		log.Printf("[datashield] Created %s from the old %s (which is no longer used and can be deleted)", configFile, legacyConfigFile)
	} else if res.created {
		log.Printf("[datashield] Created %s with the default configuration", configFile)
	}
	e.cfgWarnings, e.cfgMigrated, e.cfgLegacy = res.warnings, res.migrated, res.legacy
	e.loadUserFiles(c)
	e.cfgMu.Lock()
	e.cfg = c
	e.apply(c)
	e.cfgMu.Unlock()

	if data, err := os.ReadFile(e.path(statsFile)); err == nil {
		var st statsData
		if json.Unmarshal(data, &st) == nil {
			if st.BlockedTotal > 0 {
				e.blocked.Store(st.BlockedTotal)
			}
			if len(st.Recent) > maxRecent {
				st.Recent = st.Recent[len(st.Recent)-maxRecent:]
			}
			e.statsMu.Lock()
			e.recent = st.Recent
			for k, c := range st.Top {
				if a, err := netip.ParseAddr(k); err == nil && c > 0 && len(e.top) < maxTopIPs {
					e.top[a.Unmap()] = c
				}
			}
			e.statsMu.Unlock()
		}
	}
}

// apply rebuilds derived state from cfg. Callers must hold cfgMu for writing.
// It returns true when sources were added (so the caller should trigger a refresh).
func (e *engine) apply(c config) (newSources bool) {
	allow := mergeEntries(c.Allowlist, e.allowFile.snapshot())
	e.manual.Store(setFromEntries(mergeEntries(c.ManualBlocklist, e.manualFile.snapshot())))
	e.allow.Store(setFromEntries(allow))
	e.syncAllowHosts(allow)
	e.trusted.Store(setFromEntries(c.TrustedProxies))

	old := map[string]*source{}
	for _, s := range *e.sources.Load() {
		old[s.url] = s
	}
	next := make([]*source, 0, len(c.BlocklistURLs))
	for _, u := range c.BlocklistURLs {
		if s, ok := old[u]; ok {
			next = append(next, s)
			continue
		}
		s := &source{url: u}
		if u == defaultURL {
			s.mirrors = defaultMirrors
		}
		e.loadCache(s, c.MinValidEntries)
		next = append(next, s)
		newSources = true
	}
	e.sources.Store(&next)
	return newSources
}

func (e *engine) config() config {
	e.cfgMu.RLock()
	defer e.cfgMu.RUnlock()
	return e.cfg.clone()
}

// ---- Cache ----------------------------------------------------------------------------------

func (e *engine) cachePath(u string) string {
	sum := sha256.Sum256([]byte(u))
	return e.path("cache", hex.EncodeToString(sum[:8])+".txt")
}

func (e *engine) loadCache(s *source, min int) {
	p := e.cachePath(s.url)
	f, err := os.Open(p)
	if err != nil {
		return
	}
	defer f.Close()
	set, err := parseList(f)
	if err != nil || set.size() < min {
		return
	}
	s.set.Store(set)
	if st, err := f.Stat(); err == nil {
		s.updated = st.ModTime()
	}
	log.Printf("[datashield] Loaded %d entries from cache for %s", set.size(), redactURL(s.url))
}

func (e *engine) saveCache(s *source, body []byte) {
	if err := os.MkdirAll(e.path("cache"), 0o755); err != nil {
		log.Printf("[datashield] Could not create cache dir: %v", err)
		return
	}
	if err := writeFileAtomic(e.cachePath(s.url), body, 0o644); err != nil {
		log.Printf("[datashield] Could not write cache for %s: %v", redactURL(s.url), err)
	}
}

// ---- Refresh --------------------------------------------------------------------------------

// tryURL downloads one URL for a source. It returns notModified=true on HTTP 304.
func (e *engine) tryURL(s *source, u string, force bool, min int) (notModified bool, err error) {
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return false, errors.New("invalid URL")
	}
	req.Header.Set("User-Agent", userAgent)
	s.mu.Lock()
	etag, etagURL := s.etag, s.etagURL
	s.mu.Unlock()
	if !force && etag != "" && etagURL == u && s.set.Load() != nil {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := e.client.Do(req)
	if err != nil {
		return false, errors.New(strings.ReplaceAll(err.Error(), u, redactURL(u)))
	}
	defer resp.Body.Close()

	switch resp.StatusCode {
	case http.StatusNotModified:
		return true, nil
	case http.StatusOK:
	default:
		return false, fmt.Errorf("%s: unexpected HTTP status %d", redactURL(u), resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return false, fmt.Errorf("%s: read: %w", redactURL(u), err)
	}
	if len(body) > maxListBytes {
		return false, fmt.Errorf("%s: list larger than %d MiB", redactURL(u), maxListBytes>>20)
	}
	set, err := parseList(bytes.NewReader(body))
	if err != nil {
		return false, err
	}
	if n := set.size(); n < min {
		return false, fmt.Errorf("%s: only %d valid entries found (need at least %d), keeping existing list", redactURL(u), n, min)
	}

	s.set.Store(set)
	s.mu.Lock()
	s.etag, s.etagURL = resp.Header.Get("ETag"), u
	s.updated, s.lastErr, s.active = time.Now(), "", u
	s.mu.Unlock()
	e.saveCache(s, body)
	log.Printf("[datashield] %s updated: %d entries loaded", redactURL(u), set.size())
	return false, nil
}

// fetchSource refreshes one source, falling back to its mirrors. On total failure the previous
// data stays active and the error is recorded for the UI.
func (e *engine) fetchSource(s *source, force bool, min int) error {
	var errs []error
	for _, u := range append([]string{s.url}, s.mirrors...) {
		notModified, err := e.tryURL(s, u, force, min)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if notModified {
			s.mu.Lock()
			s.updated, s.lastErr = time.Now(), ""
			s.mu.Unlock()
		}
		return nil
	}
	err := errors.Join(errs...)
	s.mu.Lock()
	s.lastErr = err.Error()
	s.mu.Unlock()
	return err
}

// refreshAll refreshes every source. It returns an error only if all of them failed.
// force skips conditional requests and always downloads the full list.
func (e *engine) refreshAll(force bool) error {
	if !e.refreshMu.TryLock() {
		return errRefreshBusy
	}
	defer e.refreshMu.Unlock()

	min := e.config().MinValidEntries
	srcs := *e.sources.Load()
	var failed []error
	for _, s := range srcs {
		if err := e.fetchSource(s, force, min); err != nil {
			log.Printf("[datashield] Refresh failed for %s: %v", redactURL(s.url), err)
			failed = append(failed, err)
		}
	}
	if len(srcs) > 0 && len(failed) == len(srcs) {
		return errors.Join(failed...)
	}
	return nil
}

func (e *engine) refreshInterval() time.Duration {
	return time.Duration(e.config().RefreshMinutes) * time.Minute
}

func (e *engine) signalReschedule() {
	select {
	case e.reschedule <- struct{}{}:
	default:
	}
}

func (e *engine) refreshLoop(ctx context.Context) {
	for {
		timer := time.NewTimer(e.refreshInterval())
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-e.reschedule:
			timer.Stop()
			continue // interval changed: restart the wait with the new value
		case <-timer.C:
		}
		if err := e.refreshAll(false); err != nil && !errors.Is(err, errRefreshBusy) {
			log.Printf("[datashield] Scheduled refresh failed: %v", err)
		}
	}
}

// ---- Decision -------------------------------------------------------------------------------

// clientIP resolves the real client address. Forwarding headers are honoured only when the
// direct peer is a configured trusted proxy, so they cannot be spoofed by arbitrary clients.
func (e *engine) clientIP(remoteAddr string, h http.Header) (netip.Addr, bool) {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		host = remoteAddr
	}
	remote, err := netip.ParseAddr(strings.TrimSpace(host))
	if err != nil {
		return netip.Addr{}, false
	}
	remote = remote.Unmap().WithZone("")

	trusted := e.trusted.Load()
	if trusted.size() == 0 || !trusted.contains(remote) {
		return remote, true
	}
	if a, ok := forwardedIP(h, trusted); ok {
		return a, true
	}
	return remote, true
}

// forwardedIP extracts the client address from proxy headers. ok is false when none is usable.
func forwardedIP(h http.Header, trusted *ipSet) (netip.Addr, bool) {
	if v := strings.TrimSpace(h.Get("CF-Connecting-IP")); v != "" {
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap().WithZone(""), true
		}
	}
	// X-Forwarded-For: walk right-to-left, skipping our own trusted proxies; the first
	// untrusted hop is the client. Anything unparseable means we cannot trust the chain.
	if values := h.Values("X-Forwarded-For"); len(values) > 0 {
		hops := strings.Split(strings.Join(values, ","), ",")
		for i := len(hops) - 1; i >= 0; i-- {
			a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
			if err != nil {
				return netip.Addr{}, false
			}
			a = a.Unmap().WithZone("")
			if !trusted.contains(a) {
				return a, true
			}
		}
	}
	if v := strings.TrimSpace(h.Get("X-Real-IP")); v != "" {
		if a, err := netip.ParseAddr(v); err == nil {
			return a.Unmap().WithZone(""), true
		}
	}
	return netip.Addr{}, false
}

// evaluate decides whether a request must be blocked. reason is "manual" or "list" when blocked.
func (e *engine) evaluate(remoteAddr string, h http.Header) (ip netip.Addr, reason string, blocked bool) {
	ip, ok := e.clientIP(remoteAddr, h)
	if !ok || isPrivate(ip) || e.isAllowed(ip) {
		return ip, "", false
	}
	if e.manual.Load().contains(ip) {
		return ip, "manual", true
	}
	for _, s := range *e.sources.Load() {
		if s.set.Load().contains(ip) {
			return ip, "list", true
		}
	}
	return ip, "", false
}

// ---- Stats ----------------------------------------------------------------------------------

func (e *engine) recordBlock(ip netip.Addr, host, uri, reason string) {
	e.blocked.Add(1)
	e.statsDirty.Store(true)

	path := uri
	if i := strings.IndexAny(path, "?#"); i >= 0 { // never keep query strings (may contain secrets)
		path = path[:i]
	}
	ev := blockEvent{Time: time.Now(), IP: ip.String(), Host: clip(host, 120), Path: clip(path, 200), Reason: reason}

	e.statsMu.Lock()
	e.recent = append(e.recent, ev)
	if len(e.recent) > maxRecent {
		e.recent = e.recent[len(e.recent)-maxRecent:]
	}
	if _, tracked := e.top[ip]; tracked || len(e.top) < maxTopIPs {
		e.top[ip]++
	}
	e.statsMu.Unlock()
}

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (e *engine) recentBlocks() []blockEvent {
	e.statsMu.Lock()
	defer e.statsMu.Unlock()
	out := make([]blockEvent, len(e.recent))
	for i, ev := range e.recent { // newest first
		out[len(e.recent)-1-i] = ev
	}
	return out
}

func (e *engine) topIPs(n int) []topIP {
	e.statsMu.Lock()
	all := make([]topIP, 0, len(e.top))
	for ip, c := range e.top {
		all = append(all, topIP{IP: ip.String(), Count: c})
	}
	e.statsMu.Unlock()
	sort.Slice(all, func(i, j int) bool {
		if all[i].Count != all[j].Count {
			return all[i].Count > all[j].Count
		}
		return all[i].IP < all[j].IP
	})
	if len(all) > n {
		all = all[:n]
	}
	return all
}

// statsData is the content of stats.json. It is written at most once a minute and only when
// something was blocked, so it adds almost no disk activity.
type statsData struct {
	BlockedTotal int64            `json:"blocked_total"`
	Recent       []blockEvent     `json:"recent,omitempty"`
	Top          map[string]int64 `json:"top,omitempty"`
}

func (e *engine) saveStats() {
	if !e.statsDirty.Swap(false) {
		return
	}
	st := statsData{BlockedTotal: e.blocked.Load(), Top: map[string]int64{}}
	e.statsMu.Lock()
	st.Recent = append([]blockEvent(nil), e.recent...)
	e.statsMu.Unlock()
	for _, t := range e.topIPs(maxSavedTop) {
		st.Top[t.IP] = t.Count
	}
	data, err := json.Marshal(st)
	if err == nil {
		err = writeFileAtomic(e.path(statsFile), append(data, '\n'), 0o644)
	}
	if err != nil {
		e.statsDirty.Store(true)
		log.Printf("[datashield] Could not save %s: %v", statsFile, err)
	}
}

func (e *engine) statsLoop(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			e.saveStats()
			return
		case <-t.C:
			e.saveStats()
		}
	}
}
