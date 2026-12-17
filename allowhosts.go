package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
)

// The allowlist accepts DDNS host names next to IPs and CIDRs. Names are resolved at startup,
// whenever the list changes and every allowResolveInterval; the addresses they resolve to are
// allowed exactly like static entries. If a lookup fails the last good addresses stay in force.

const (
	allowResolveInterval = 5 * time.Minute
	allowLookupTimeout   = 5 * time.Second
	maxHostIPs           = 16 // addresses kept per host name
)

var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// normalizeHostname returns the lower-case host name, or false when s is not a plausible DNS
// name (IP literals, single labels and anything with unusual characters are rejected).
func normalizeHostname(s string) (string, bool) {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if s == "" || len(s) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return "", false
	}
	labels := strings.Split(s, ".")
	if len(labels) < 2 {
		return "", false
	}
	for _, l := range labels {
		if !hostLabel.MatchString(l) {
			return "", false
		}
	}
	if strings.Trim(labels[len(labels)-1], "0123456789") == "" { // numeric TLD: looks like a bad IP
		return "", false
	}
	return s, true
}

// cleanAllow keeps valid IP/CIDR entries (canonical form) and valid host names, without duplicates.
func cleanAllow(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		entry := ""
		if p, err := parseEntry(s); err == nil {
			entry = canonical(p)
		} else if h, ok := normalizeHostname(s); ok {
			entry = h
		}
		if entry != "" && !slices.Contains(out, entry) {
			out = append(out, entry)
		}
	}
	if len(out) > maxListEntries {
		out = out[:maxListEntries]
	}
	return out
}

// allowHostsOf returns the host-name entries of an allowlist.
func allowHostsOf(entries []string) []string {
	var hosts []string
	for _, s := range entries {
		if _, err := parseEntry(s); err != nil {
			if h, ok := normalizeHostname(s); ok {
				hosts = append(hosts, h)
			}
		}
	}
	return hosts
}

type hostState struct {
	ips      []string
	resolved time.Time
	err      string
}

type hostStatus struct {
	Host     string    `json:"host"`
	IPs      []string  `json:"ips"`
	Resolved time.Time `json:"resolved"`
	Error    string    `json:"error,omitempty"`
}

func defaultLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// isAllowed reports whether ip is covered by the allowlist (static entries or resolved names).
func (e *engine) isAllowed(ip netip.Addr) bool {
	return e.allow.Load().contains(ip) || e.allowDyn.Load().contains(ip)
}

func (e *engine) signalResolve() {
	select {
	case e.resolveNow <- struct{}{}:
	default:
	}
}

// syncAllowHosts is called from apply (cfgMu held): it records the configured names, drops state
// of removed ones and asks for a lookup when the set of names changed.
func (e *engine) syncAllowHosts(entries []string) {
	hosts := allowHostsOf(entries)
	prev := e.allowHosts.Swap(&hosts)
	e.dnsMu.Lock()
	for h := range e.dns {
		if !slices.Contains(hosts, h) {
			delete(e.dns, h)
		}
	}
	e.rebuildAllowDynLocked()
	e.dnsMu.Unlock()
	if prev == nil || !slices.Equal(*prev, hosts) {
		e.signalResolve()
	}
}

func (e *engine) rebuildAllowDynLocked() {
	var entries []string
	for _, st := range e.dns {
		entries = append(entries, st.ips...)
	}
	e.allowDyn.Store(setFromEntries(entries))
}

// resolveAllow looks up every configured host name once.
func (e *engine) resolveAllow(ctx context.Context) {
	hosts := *e.allowHosts.Load()
	for _, h := range hosts {
		lctx, cancel := context.WithTimeout(ctx, allowLookupTimeout)
		addrs, err := e.lookup(lctx, h)
		cancel()
		if err == nil && len(addrs) == 0 {
			err = errors.New("no addresses returned")
		}

		e.dnsMu.Lock()
		st := e.dns[h]
		if st == nil {
			st = &hostState{}
			e.dns[h] = st
		}
		if err != nil {
			if st.err != err.Error() {
				log.Printf("[datashield] Allowlist host %s: lookup failed, keeping previous addresses: %v", h, err)
			}
			st.err = err.Error()
		} else {
			ips := make([]string, 0, len(addrs))
			for _, a := range addrs {
				s := a.Unmap().WithZone("").String()
				if !slices.Contains(ips, s) && len(ips) < maxHostIPs {
					ips = append(ips, s)
				}
			}
			slices.Sort(ips)
			if !slices.Equal(ips, st.ips) {
				log.Printf("[datashield] Allowlist host %s resolves to %s", h, strings.Join(ips, ", "))
			}
			st.ips, st.resolved, st.err = ips, time.Now(), ""
		}
		e.rebuildAllowDynLocked()
		e.dnsMu.Unlock()
	}
}

func (e *engine) allowResolveLoop(ctx context.Context) {
	t := time.NewTicker(allowResolveInterval)
	defer t.Stop()
	e.resolveAllow(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-e.resolveNow:
		}
		e.resolveAllow(ctx)
	}
}

func (e *engine) allowHostStatus() []hostStatus {
	out := []hostStatus{}
	hosts := e.allowHosts.Load()
	if hosts == nil {
		return out
	}
	e.dnsMu.Lock()
	defer e.dnsMu.Unlock()
	for _, h := range *hosts {
		hs := hostStatus{Host: h, IPs: []string{}}
		if st := e.dns[h]; st != nil {
			hs.IPs = append(hs.IPs, st.ips...)
			hs.Resolved, hs.Error = st.resolved, st.err
		}
		out = append(out, hs)
	}
	return out
}
