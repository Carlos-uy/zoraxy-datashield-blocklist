package main

import (
	"context"
	"fmt"
	"log"
	"time"
)

// Stale-list alerts. A list is stale when it has not updated successfully for
// max(24h, 3 x refresh interval), or has not loaded at all 30 minutes after start.
// The alert is a warning banner in the plugin UI plus a line in the Zoraxy log; it can be
// switched off with alert_banner in config.yaml.

const (
	alertCheckInterval = 10 * time.Minute
	neverLoadedAfter   = 30 * time.Minute
	minStaleAfter      = 24 * time.Hour
)

// staleInfo describes one stale list. Msg is the sentence shown in the UI banner and the log.
type staleInfo struct {
	List string // redacted URL
	Age  time.Duration
	Err  string
	Msg  string
}

func fmtAge(d time.Duration) string {
	d = d.Round(time.Minute)
	if h := int(d.Hours()); h > 0 {
		return fmt.Sprintf("%dh %dm", h, int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dm", int(d.Minutes()))
}

func staleAfter(c config) time.Duration {
	d := 3 * time.Duration(c.RefreshMinutes) * time.Minute
	if d < minStaleAfter {
		d = minStaleAfter
	}
	return d
}

// sourceInfo describes a source's current state (age since the last successful update, or since
// start if it never loaded, plus the last error) in the same shape used for real alerts.
func (e *engine) sourceInfo(s *source, now time.Time) (info staleInfo, neverLoaded bool) {
	s.mu.Lock()
	updated, lastErr := s.updated, s.lastErr
	s.mu.Unlock()

	suffix := ""
	if lastErr != "" {
		suffix = " (last error: " + clip(lastErr, 160) + ")"
	}
	info = staleInfo{List: redactURL(s.url), Err: lastErr}
	if updated.IsZero() {
		info.Age = now.Sub(e.started)
		info.Msg = fmt.Sprintf("%s: not loaded %s after start%s", info.List, fmtAge(info.Age), suffix)
		return info, true
	}
	info.Age = now.Sub(updated)
	info.Msg = fmt.Sprintf("%s: no successful update for %s%s", info.List, fmtAge(info.Age), suffix)
	return info, false
}

// staleSources returns the stale lists, keyed by source URL.
func (e *engine) staleSources(now time.Time) map[string]staleInfo {
	limit := staleAfter(e.config())
	out := map[string]staleInfo{}
	for _, s := range *e.sources.Load() {
		info, never := e.sourceInfo(s, now)
		if (never && info.Age > neverLoadedAfter) || (!never && info.Age > limit) {
			out[s.url] = info
		}
	}
	return out
}

func (e *engine) alertLoop(ctx context.Context) {
	timer := time.NewTimer(2 * time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		e.checkAlerts(time.Now())
		timer.Reset(alertCheckInterval)
	}
}

// checkAlerts logs on transitions only: a list becoming stale, and a stale list recovering.
func (e *engine) checkAlerts(now time.Time) {
	cfg := e.config()
	cur := e.staleSources(now)

	e.alertMu.Lock()
	prev := e.alerted
	e.alerted = cur
	e.alertMu.Unlock()

	if !cfg.bannerOn() {
		return
	}
	for u, info := range cur {
		if _, was := prev[u]; !was {
			log.Printf("[datashield] ALERT: Data-Shield list out of date - %s", info.Msg)
		}
	}
	for u, info := range prev {
		if _, still := cur[u]; !still {
			log.Printf("[datashield] ALERT: Data-Shield list recovered - %s: updating again", info.List)
		}
	}
}
