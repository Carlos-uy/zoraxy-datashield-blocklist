package main

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Block page redirect (block_page_url) and the sniff -> capture hand-over of the block reason.

const maxBlockPageURLLength = 2048

// validBlockPageURL accepts an absolute http(s) URL without credentials or fragment.
func validBlockPageURL(raw string) error {
	if len(raw) > maxBlockPageURLLength {
		return fmt.Errorf("must be at most %d characters", maxBlockPageURLLength)
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("must be an absolute http or https URL")
	}
	if u.User != nil {
		return fmt.Errorf("must not contain credentials")
	}
	if u.Fragment != "" {
		return fmt.Errorf("must not contain a #fragment")
	}
	return nil
}

// redirectTarget adds ip, host, reason and time (RFC 3339, UTC) to base, keeping its own query
// parameters. Empty values are left out.
func redirectTarget(base, ip, host, reason string, t time.Time) (string, bool) {
	if validBlockPageURL(base) != nil {
		return "", false
	}
	p, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	q := p.Query()
	for k, v := range map[string]string{"ip": ip, "host": host, "reason": reason} {
		if v != "" {
			q.Set(k, v)
		}
	}
	q.Set("time", t.UTC().Format(time.RFC3339))
	p.RawQuery = q.Encode()
	return p.String(), true
}

// sameHost reports whether the request host (with or without port) is the host of base, so a
// redirect to a page that Zoraxy itself serves behind this plugin cannot loop.
func sameHost(base, requestHost string) bool {
	p, err := url.Parse(base)
	if err != nil {
		return false
	}
	h := requestHost
	if i := strings.LastIndex(h, ":"); i > strings.LastIndex(h, "]") {
		h = h[:i]
	}
	return strings.EqualFold(strings.Trim(h, "[]"), p.Hostname())
}

// Zoraxy sends the sniff request and, when the plugin accepts it, the request itself to the block
// endpoint, both with the same X-Zoraxy-RequestID. The sniff step knows the real client address
// and why it is blocked; pending carries them to the block step.

const (
	pendingTTL = 30 * time.Second
	pendingMax = 10000
)

type blockInfo struct {
	IP     string
	Reason string // "list" or "manual"
}

type pendingEntry struct {
	info    blockInfo
	expires time.Time
}

type pending struct {
	mu      sync.Mutex
	entries map[string]pendingEntry
	now     func() time.Time
	swept   time.Time
}

func newPending() *pending { return &pending{entries: map[string]pendingEntry{}, now: time.Now} }

// put stores info under the request id; an empty id (not from Zoraxy's dynamic router) is ignored.
func (p *pending) put(id string, info blockInfo) {
	if id == "" {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if len(p.entries) >= pendingMax/2 && now.Sub(p.swept) >= time.Second { // at most one sweep a second
		p.swept = now
		for k, e := range p.entries {
			if now.After(e.expires) {
				delete(p.entries, k)
			}
		}
	}
	if len(p.entries) >= pendingMax {
		return // flooded: the block page just shows "-" instead of growing without limit
	}
	p.entries[id] = pendingEntry{info: info, expires: now.Add(pendingTTL)}
}

// take returns and forgets the info stored under id.
func (p *pending) take(id string) (blockInfo, bool) {
	if id == "" {
		return blockInfo{}, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.entries[id]
	if !ok {
		return blockInfo{}, false
	}
	delete(p.entries, id)
	if p.now().After(e.expires) {
		return blockInfo{}, false
	}
	return e.info, true
}
