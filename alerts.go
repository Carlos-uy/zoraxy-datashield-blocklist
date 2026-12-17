package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"mime"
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

	maxAlertTitleRunes = 100
	maxAlertTextRunes  = 500

	defaultRecoverTitle = "Data-Shield list recovered"
	defaultAlertTitle   = "Data-Shield list out of date"
	defaultRecoverText  = "{{LIST}}: updating again"
)

// staleInfo describes one stale list. Msg is the default sentence (also used by the UI banner).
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

// alertVar is a variable users can put in the alert texts as {{NAME}}. This list is the single
// source of truth: the UI reads it from /api/status to build its "Insert variable" menus and
// help text, and renderAlertText substitutes exactly these names. To add a variable, add it
// here and return its value from alertValues and/or recoverValues (a test enforces this).
type alertVar struct {
	Name    string `json:"name"`
	Desc    string `json:"desc"`
	Alert   bool   `json:"alert"`   // usable in the "out of date" title and message
	Recover bool   `json:"recover"` // usable in the "recovered" title and message
}

var alertVars = []alertVar{
	{Name: "LIST", Desc: "address of the list, without credentials", Alert: true, Recover: true},
	{Name: "AGE", Desc: "time without a successful update, for example 25h 3m", Alert: true},
	{Name: "ERROR", Desc: "last error of the list (may be empty)", Alert: true},
}

func alertValues(info staleInfo) map[string]string {
	return map[string]string{"LIST": info.List, "AGE": fmtAge(info.Age), "ERROR": info.Err}
}

func recoverValues(list string) map[string]string {
	return map[string]string{"LIST": list}
}

// renderAlertText replaces every declared {{NAME}} in a user-written alert text; names without a
// value become empty. The result is plain text (it goes to ntfy, not to a web page).
func renderAlertText(tpl string, vals map[string]string) string {
	pairs := make([]string, 0, 2*len(alertVars))
	for _, v := range alertVars {
		pairs = append(pairs, "{{"+v.Name+"}}", vals[v.Name])
	}
	return strings.NewReplacer(pairs...).Replace(tpl)
}

// clipRunes shortens s to at most n runes without splitting a UTF-8 sequence.
func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}

// headerSafe makes a value usable as an HTTP header: control characters are dropped and
// non-ASCII text is RFC 2047 encoded, which ntfy decodes (see the ntfy "UTF-8 in headers" note).
func headerSafe(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	return mime.QEncoding.Encode("UTF-8", strings.TrimSpace(s))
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

// checkAlerts notifies on transitions only: a list becoming stale, and a stale list recovering.
func (e *engine) checkAlerts(now time.Time) {
	cfg := e.config()
	cur := e.staleSources(now)

	e.alertMu.Lock()
	prev := e.alerted
	e.alerted = cur
	e.alertMu.Unlock()

	for u, info := range cur {
		if _, was := prev[u]; !was {
			title, text := alertTexts(cfg, info)
			e.notify(cfg, title, info.Msg, text, "high")
		}
	}
	for u, info := range prev {
		if _, still := cur[u]; !still {
			title, text := recoverTexts(cfg, info.List)
			e.notify(cfg, title, text, text, "default")
		}
	}
}

// alertTexts returns the ntfy title and text for a stale list: the user's texts when set,
// otherwise the defaults.
func alertTexts(cfg config, info staleInfo) (title, text string) {
	vals := alertValues(info)
	title = defaultAlertTitle
	if cfg.AlertTitle != "" {
		title = renderAlertText(cfg.AlertTitle, vals)
	}
	text = info.Msg
	if cfg.AlertText != "" {
		text = renderAlertText(cfg.AlertText, vals)
	}
	return title, text
}

func recoverTexts(cfg config, list string) (title, text string) {
	vals := recoverValues(list)
	title = defaultRecoverTitle
	if cfg.RecoverTitle != "" {
		title = renderAlertText(cfg.RecoverTitle, vals)
	}
	tpl := defaultRecoverText
	if cfg.RecoverText != "" {
		tpl = cfg.RecoverText
	}
	return title, renderAlertText(tpl, vals)
}

// notify writes the log line (banner channel, always the default sentence) and sends the
// ntfy message (ntfy channel, with the user's texts).
func (e *engine) notify(cfg config, title, logMsg, ntfyText, priority string) {
	if cfg.bannerOn() {
		log.Printf("[datashield] ALERT: %s - %s", title, logMsg)
	}
	if cfg.AlertNtfy && cfg.NtfyURL != "" {
		go func() {
			if err := sendNtfy(cfg, title, ntfyText, priority); err != nil {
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
	req.Header.Set("Title", headerSafe(title))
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

// ntfyTestHandler (POST) sends two test messages built from the saved texts and the REAL current
// data of the first configured list (its URL, the time since its last successful update and its
// last error), exactly as a real alert would look, with "[TEST] " in front of each title. Both use
// priority "default" so automations filtering on high priority are not triggered by a test.
func (e *engine) ntfyTestHandler(w http.ResponseWriter, r *http.Request) {
	requirePost(func(w http.ResponseWriter, r *http.Request) {
		cfg := e.config()
		if cfg.NtfyURL == "" {
			http.Error(w, "Bad Request: save a ntfy URL first", http.StatusBadRequest)
			return
		}
		srcs := *e.sources.Load()
		if len(srcs) == 0 {
			http.Error(w, "Bad Request: no blocklist configured", http.StatusBadRequest)
			return
		}
		info, _ := e.sourceInfo(srcs[0], time.Now())
		title, text := alertTexts(cfg, info)
		if err := sendNtfy(cfg, "[TEST] "+title, text, "default"); err != nil {
			http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
			return
		}
		title, text = recoverTexts(cfg, info.List)
		if err := sendNtfy(cfg, "[TEST] "+title, text, "default"); err != nil {
			http.Error(w, "Bad Gateway: "+err.Error(), http.StatusBadGateway)
			return
		}
		writeJSON(w, map[string]string{"status": "sent"})
	})(w, r)
}
