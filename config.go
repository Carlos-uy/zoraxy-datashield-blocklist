package main

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"slices"
	"strings"
)

const (
	defaultURL = "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt"

	defaultRefreshMinutes = 120 // upstream republishes every ~2h; conditional GETs (ETag) keep this cheap
	minRefreshMinutes     = 15
	maxRefreshMinutes     = 7 * 24 * 60
	defaultMinValid       = 1000
	maxSources            = 20
	maxListEntries        = 10000 // per user-managed list (manual blocklist, allowlist, trusted proxies)

	configFile = "config.json"
)

// defaultMirrors are official upstream mirrors of the default list (see the Data-Shield README).
// They are only tried, in order, when the primary default URL fails.
var defaultMirrors = []string{
	"https://gitlab.com/duggytuxy/Data-Shield-IPv4-Blocklist/-/raw/main/prod_data-shield_ipv4_blocklist.txt?ref_type=heads",
	"https://codeberg.org/duggytuxy21/Data-Shield_IPv4_Blocklist/raw/branch/main/prod_data-shield_ipv4_blocklist.txt",
	"https://bitbucket.org/duggytuxy/data-shield-ipv4-blocklist/raw/HEAD/prod_data-shield_ipv4_blocklist.txt",
}

// config is persisted as config.json next to the plugin binary.
type config struct {
	BlocklistURLs   []string `json:"blocklist_urls"`
	BlocklistURL    string   `json:"blocklist_url,omitempty"` // legacy single-URL field (read-only, migrated)
	RefreshMinutes  int      `json:"refresh_minutes"`
	MinValidEntries int      `json:"min_valid_entries"`
	TrustedProxies  []string `json:"trusted_proxies"`
	Allowlist       []string `json:"allowlist"`
	ManualBlocklist []string `json:"manual_blocklist"`
	BlockPageFile   string   `json:"block_page_file"`         // custom 403 page (.html), relative to the plugin folder or absolute
	AlertBanner     *bool    `json:"alert_banner,omitempty"`  // stale-list banner + log line (default on)
	AlertNtfy       bool     `json:"alert_ntfy"`              // stale-list notifications to ntfy
	NtfyURL         string   `json:"ntfy_url"`                // full topic URL, e.g. https://ntfy.example.com/topic
	NtfyToken       string   `json:"ntfy_token,omitempty"`    // optional access token (never shown in the UI)
	AlertTitle      string   `json:"alert_title,omitempty"`   // custom ntfy title for "list out of date" (empty = default)
	AlertText       string   `json:"alert_text,omitempty"`    // custom ntfy text, may use {{LIST}} {{AGE}} {{ERROR}}
	RecoverTitle    string   `json:"recover_title,omitempty"` // custom title for "list recovered"
	RecoverText     string   `json:"recover_text,omitempty"`  // custom text for "list recovered", may use {{LIST}}
}

// bannerOn reports whether the banner/log alert channel is enabled (it is by default).
func (c config) bannerOn() bool { return c.AlertBanner == nil || *c.AlertBanner }

func (c config) clone() config {
	c.BlocklistURLs = slices.Clone(c.BlocklistURLs)
	c.TrustedProxies = slices.Clone(c.TrustedProxies)
	c.Allowlist = slices.Clone(c.Allowlist)
	c.ManualBlocklist = slices.Clone(c.ManualBlocklist)
	if c.AlertBanner != nil {
		v := *c.AlertBanner
		c.AlertBanner = &v
	}
	return c
}

// normalize fills defaults, migrates the legacy field, and drops invalid or duplicate entries.
func (c *config) normalize() {
	if len(c.BlocklistURLs) == 0 && c.BlocklistURL != "" {
		c.BlocklistURLs = []string{c.BlocklistURL}
	}
	c.BlocklistURL = ""

	urls := make([]string, 0, len(c.BlocklistURLs))
	for _, u := range c.BlocklistURLs {
		u = strings.TrimSpace(u)
		if validateURL(u) == nil && !slices.Contains(urls, u) {
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 {
		urls = []string{defaultURL}
	}
	if len(urls) > maxSources {
		urls = urls[:maxSources]
	}
	c.BlocklistURLs = urls

	switch {
	case c.RefreshMinutes <= 0:
		c.RefreshMinutes = defaultRefreshMinutes
	case c.RefreshMinutes < minRefreshMinutes:
		c.RefreshMinutes = minRefreshMinutes
	case c.RefreshMinutes > maxRefreshMinutes:
		c.RefreshMinutes = maxRefreshMinutes
	}
	if c.MinValidEntries <= 0 {
		c.MinValidEntries = defaultMinValid
	}

	c.TrustedProxies = cleanEntries(c.TrustedProxies)
	c.Allowlist = cleanAllow(c.Allowlist)
	c.ManualBlocklist = cleanEntries(c.ManualBlocklist)
	c.NtfyURL = strings.TrimSpace(c.NtfyURL)
	c.NtfyToken = strings.TrimSpace(c.NtfyToken)
	c.AlertTitle = clipRunes(strings.TrimSpace(c.AlertTitle), maxAlertTitleRunes)
	c.RecoverTitle = clipRunes(strings.TrimSpace(c.RecoverTitle), maxAlertTitleRunes)
	c.AlertText = clipRunes(strings.TrimSpace(c.AlertText), maxAlertTextRunes)
	c.RecoverText = clipRunes(strings.TrimSpace(c.RecoverText), maxAlertTextRunes)
	if c.NtfyURL != "" && validateURL(c.NtfyURL) != nil {
		c.NtfyURL = ""
	}
	if c.NtfyURL == "" {
		c.AlertNtfy = false
	}
	c.BlockPageFile = strings.TrimSpace(c.BlockPageFile)
	if c.BlockPageFile != "" && validBlockPageName(c.BlockPageFile) != nil {
		c.BlockPageFile = ""
	}
}

// cleanEntries keeps valid IP/CIDR entries in canonical form, without duplicates, preserving order.
func cleanEntries(in []string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		p, err := parseEntry(s)
		if err != nil {
			continue
		}
		c := canonical(p)
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if len(out) > maxListEntries {
		out = out[:maxListEntries]
	}
	return out
}

func validateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("must be a valid http or https URL")
	}
	return nil
}

// redactURL drops query string and credentials so URLs can be logged or shown in errors safely.
func redactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "<invalid url>"
	}
	return u.Scheme + "://" + u.Host + u.Path
}

func loadConfigFile(path string) (config, error) {
	var c config
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			c.normalize()
			return c, nil
		}
		return c, err
	}
	if err := json.Unmarshal(data, &c); err != nil {
		return config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	c.normalize()
	return c, nil
}

func saveConfigFile(path string, c config) error {
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(path, data, 0o600) // may hold the ntfy token
}

// writeFileAtomic writes to a temporary file and renames it, so a crash never leaves a truncated file.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}
