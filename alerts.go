package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Stale-list alerts. A list is stale when it has not updated successfully for
// max(24h, 3 x refresh interval), or has not loaded at all 30 minutes after start.
// Two independent channels, each switched on or off in the UI:
//   - banner: warning banner in the plugin UI plus a line in the Zoraxy log
//   - ntfy:   message published to a ntfy topic (https://docs.ntfy.sh/publish/)

const (
	alertCheckInterval = 10 * time.Minute
	neverLoadedAfter   = 30 * time.Minute
	minStaleAfter      = 24 * time.Hour
	ntfyTimeout        = 10 * time.Second
	maxNtfyBody        = 1000
)

func staleAfter(c config) time.Duration {
	d := 3 * time.Duration(c.RefreshMinutes) * time.Minute
	if d < minStaleAfter {
		d = minStaleAfter
	}
	return d
}

// staleSources returns a message per stale source, keyed by source URL.
func (e *engine) staleSources(now time.Time) map[string]string {
	limit := staleAfter(e.config())
	out := map[string]string{}
	for _, s := range *e.sources.Load() {
		s.mu.Lock()
		updated, lastErr := s.updated, s.lastErr
		s.mu.Unlock()

		suffix := ""
		if lastErr != "" {
			suffix = " (last error: " + clip(lastErr, 160) + ")"
		}
		if updated.IsZero() {
			if age := now.Sub(e.started); age > neverLoadedAfter {
				out[s.url] = fmt.Sprintf("%s: not loaded %s after start%s", redactURL(s.url), age.Round(time.Minute), suffix)
			}
		} else if age := now.Sub(updated); age > limit {
			out[s.url] = fmt.Sprintf("%s: no successful update for %s%s", redactURL(s.url), age.Round(time.Minute), suffix)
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

// checkAlerts notifies on transitions only: a list becoming stale, and a stale list recovering.
func (e *engine) checkAlerts(now time.Time) {
	cfg := e.config()
	cur := e.staleSources(now)

	e.alertMu.Lock()
	prev := e.alerted
	e.alerted = cur
	e.alertMu.Unlock()

	for u, msg := range cur {
		if _, was := prev[u]; !was {
			e.notify(cfg, "Data-Shield list out of date", msg, "high")
		}
	}
	for u := range prev {
		if _, still := cur[u]; !still {
			e.notify(cfg, "Data-Shield list recovered", redactURL(u)+": updating again", "default")
		}
	}
}

func (e *engine) notify(cfg config, title, msg, priority string) {
	if cfg.bannerOn() {
		log.Printf("[datashield] ALERT: %s - %s", title, msg)
	}
	if cfg.AlertNtfy && cfg.NtfyURL != "" {
		go func() {
			if err := sendNtfy(cfg, title, msg, priority); err != nil {
				log.Printf("[datashield] ntfy notification failed: %v", err)
			}
		}()
	}
}

// sendNtfy publishes a plain-text message. Header names and values follow the ntfy docs:
// Title, Priority (min/low/default/high/max or 1-5) and "Authorization: Bearer <token>".
func sendNtfy(cfg config, title, msg, priority string) error {
	u, err := url.Parse(cfg.NtfyURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid ntfy URL")
	}
	ctx, cancel := context.WithTimeout(context.Background(), ntfyTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.NtfyURL, strings.NewReader(clip(msg, maxNtfyBody)))
	if err != nil {
		return fmt.Errorf("invalid ntfy URL")
	}
	req.Header.Set("Content-Type", "text/plain; charset=utf-8")
	req.Header.Set("Title", title)
	req.Header.Set("Priority", priority)
	if cfg.NtfyToken != "" {
		req.Header.Set("Authorization", "Bearer "+cfg.NtfyToken)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach %s: %w", u.Host, urlErrorCause(err))
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("%s answered HTTP %d", u.Host, resp.StatusCode)
	}
	return nil
}

// urlErrorCause strips the request URL (it may hold a secret topic) from a client error.
func urlErrorCause(err error) error {
	if ue, ok := err.(*url.Error); ok {
		return ue.Err
	}
	return err
}

// ntfyTestHandler (POST) sends a test message using the saved settings.
func (e *engine) ntfyTestHandler(w http.ResponseWriter, r *http.Request) {
	requirePost(func(w http.ResponseWriter, r *http.Request) {
		cfg := e.config()
		if cfg.NtfyURL == "" {
			http.Error(w, "Bad Request: save a ntfy URL first", http.StatusBadRequest)
			return
		}
		if err := sendNtfy(cfg, "Data-Shield Blocklist", "Test notification: ntfy is configured correctly.", "default"); err != nil {
			http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]string{"status": "sent"})
	})(w, r)
}
