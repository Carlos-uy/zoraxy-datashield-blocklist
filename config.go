package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

const (
	defaultURL = "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt"

	defaultRefreshMinutes = 120 // upstream republishes every ~2h; conditional GETs (ETag) keep this cheap
	minRefreshMinutes     = 15
	maxRefreshMinutes     = 7 * 24 * 60
	defaultMinValid       = 1000
	maxSources            = 20
	maxListEntries        = 10000 // per user-managed list (manual blocklist, allowlist, trusted proxies)

	configFile       = "config.yaml"
	legacyConfigFile = "config.json" // read once to migrate, never written or deleted
)

// defaultMirrors are official upstream mirrors of the default list (see the Data-Shield README).
// They are only tried, in order, when the primary default URL fails.
var defaultMirrors = []string{
	"https://gitlab.com/duggytuxy/Data-Shield-IPv4-Blocklist/-/raw/main/prod_data-shield_ipv4_blocklist.txt?ref_type=heads",
	"https://codeberg.org/duggytuxy21/Data-Shield_IPv4_Blocklist/raw/branch/main/prod_data-shield_ipv4_blocklist.txt",
	"https://bitbucket.org/duggytuxy/data-shield-ipv4-blocklist/raw/HEAD/prod_data-shield_ipv4_blocklist.txt",
}

// config is read from config.yaml next to the plugin binary (the web page only shows it). The json
// tags exist only to migrate an old config.json.
type config struct {
	BlocklistURLs   []string `json:"blocklist_urls" yaml:"blocklist_urls"`
	BlocklistURL    string   `json:"blocklist_url,omitempty" yaml:"-"` // legacy single-URL field (config.json only)
	RefreshMinutes  int      `json:"refresh_minutes" yaml:"refresh_minutes"`
	MinValidEntries int      `json:"min_valid_entries" yaml:"min_valid_entries"`
	TrustedProxies  []string `json:"trusted_proxies" yaml:"trusted_proxies"`
	Allowlist       []string `json:"allowlist" yaml:"allowlist"`
	ManualBlocklist []string `json:"manual_blocklist" yaml:"manual_blocklist"`
	// Text files (one entry per line) added to allowlist / manual_blocklist, reloaded when they change.
	AllowlistFile       string `json:"-" yaml:"allowlist_file"`
	ManualBlocklistFile string `json:"-" yaml:"manual_blocklist_file"`
	BlockPageFile       string `json:"block_page_file" yaml:"block_page_file"` // custom 403 page (.html), relative to the plugin folder or absolute
	BlockPageURL        string `json:"block_page_url" yaml:"block_page_url"`   // redirect blocked visitors here (302) instead of serving a page
	AlertBanner         *bool  `json:"alert_banner,omitempty" yaml:"alert_banner"`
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
	c.AllowlistFile = cleanFilePath(c.AllowlistFile)
	c.ManualBlocklistFile = cleanFilePath(c.ManualBlocklistFile)
	c.BlockPageFile = strings.TrimSpace(c.BlockPageFile)
	if c.BlockPageFile != "" && validBlockPageName(c.BlockPageFile) != nil {
		c.BlockPageFile = ""
	}
	c.BlockPageURL = strings.TrimSpace(c.BlockPageURL)
	if c.BlockPageURL != "" && validBlockPageURL(c.BlockPageURL) != nil {
		c.BlockPageURL = ""
	}
}

// cleanFilePath trims a configured file path; a path with a NUL byte is dropped.
func cleanFilePath(p string) string {
	p = strings.TrimSpace(p)
	if strings.ContainsRune(p, 0) {
		return ""
	}
	return p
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

// loadResult is what loadConfig found.
type loadResult struct {
	cfg      config
	err      error    // config.yaml exists but cannot be used: defaults are active
	warnings []string // entries that were dropped or adjusted
	migrated bool     // config.yaml was just created from an old config.json
	created  bool     // no configuration existed: a commented config.yaml was written
	legacy   bool     // an old config.json is still next to the plugin (ignored)
}

// loadConfig reads dir/config.yaml. Without one it migrates a legacy config.json (which is left
// untouched) or writes a commented default file, so every option is visible.
func loadConfig(dir string) loadResult {
	var res loadResult
	yamlPath, jsonPath := filepath.Join(dir, configFile), filepath.Join(dir, legacyConfigFile)
	_, jerr := os.Stat(jsonPath)
	res.legacy = jerr == nil

	var raw config
	data, err := os.ReadFile(yamlPath)
	switch {
	case err == nil:
		dec := yaml.NewDecoder(bytes.NewReader(data))
		dec.KnownFields(true) // a typo in a key must not silently disable a setting
		if err := dec.Decode(&raw); err != nil && err.Error() != "EOF" {
			res.err = fmt.Errorf("parse %s: %w", configFile, err)
			raw = config{}
		}
	case os.IsNotExist(err):
		if res.legacy {
			if jd, rerr := os.ReadFile(jsonPath); rerr == nil && json.Unmarshal(jd, &raw) == nil {
				res.migrated = true
			} else {
				raw = config{}
			}
		}
		if !res.migrated {
			res.created = true
		}
	default:
		res.err = fmt.Errorf("read %s: %w", configFile, err)
	}

	res.warnings = raw.problems()
	raw.normalize()
	res.cfg = raw
	if (res.migrated || res.created) && res.err == nil {
		if werr := writeFileAtomic(yamlPath, renderConfig(raw), 0o600); werr != nil {
			res.err = fmt.Errorf("write %s: %w", configFile, werr)
		}
	}
	return res
}

// problems lists the entries normalize() is going to drop or adjust, so they can be shown.
func (c config) problems() []string {
	var p []string
	bad := func(field string, entries []string, parse func(string) bool) {
		for _, e := range entries {
			if strings.TrimSpace(e) != "" && !parse(strings.TrimSpace(e)) {
				p = append(p, fmt.Sprintf("%s: ignored invalid entry %q", field, clip(e, 60)))
			}
		}
	}
	isEntry := func(s string) bool { _, err := parseEntry(s); return err == nil }
	bad("blocklist_urls", c.BlocklistURLs, func(s string) bool { return validateURL(s) == nil })
	bad("trusted_proxies", c.TrustedProxies, isEntry)
	bad("manual_blocklist", c.ManualBlocklist, isEntry)
	bad("allowlist", c.Allowlist, func(s string) bool { _, ok := normalizeHostname(s); return isEntry(s) || ok })
	if c.RefreshMinutes != 0 && (c.RefreshMinutes < minRefreshMinutes || c.RefreshMinutes > maxRefreshMinutes) {
		p = append(p, fmt.Sprintf("refresh_minutes: %d is outside %d-%d and was adjusted", c.RefreshMinutes, minRefreshMinutes, maxRefreshMinutes))
	}
	if u := strings.TrimSpace(c.BlockPageURL); u != "" {
		if err := validBlockPageURL(u); err != nil {
			p = append(p, "block_page_url: "+err.Error()+" (ignored)")
		}
	}
	if f := strings.TrimSpace(c.BlockPageFile); f != "" {
		if err := validBlockPageName(f); err != nil {
			p = append(p, "block_page_file: "+err.Error()+" (ignored)")
		}
	}
	return p
}

// yamlStr renders s as a double-quoted YAML scalar.
func yamlStr(s string) string {
	n := yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: s, Style: yaml.DoubleQuotedStyle}
	b, err := yaml.Marshal(&n)
	if err != nil {
		return strconv.Quote(s)
	}
	return strings.TrimRight(string(b), "\n")
}

func yamlList(key string, items []string) string {
	if len(items) == 0 {
		return key + ": []\n"
	}
	var b strings.Builder
	b.WriteString(key + ":\n")
	for _, it := range items {
		b.WriteString("  - " + yamlStr(it) + "\n")
	}
	return b.String()
}

// renderConfig writes c as a commented config.yaml.
func renderConfig(c config) []byte {
	var b strings.Builder
	w := func(s string) { b.WriteString(s) }
	w("# Data-Shield Blocklist for Zoraxy - configuration.\n")
	w("# Edit this file and restart the plugin (disable and enable it in Zoraxy) to apply the changes.\n")
	w("# The plugin's web page only shows what is configured here; it does not change this file.\n\n")

	w("# Block lists: plain text, one IP or CIDR per line. The default list falls back to the official\n")
	w("# GitLab, Codeberg and Bitbucket mirrors. If empty, the default Data-Shield list is used.\n")
	w(yamlList("blocklist_urls", c.BlocklistURLs))
	w("\n# How often the lists are downloaded (15 to 10080 minutes).\n")
	w("refresh_minutes: " + strconv.Itoa(c.RefreshMinutes) + "\n")
	w("# A download with fewer valid entries than this never replaces the active data.\n")
	w("min_valid_entries: " + strconv.Itoa(c.MinValidEntries) + "\n")

	w("\n# IPs/CIDRs of reverse proxies in front of Zoraxy (CDN, load balancer). Only they may tell the\n")
	w("# plugin the real client IP (CF-Connecting-IP, X-Forwarded-For, X-Real-IP).\n")
	w(yamlList("trusted_proxies", c.TrustedProxies))
	w("\n# Never blocked: an IP, a CIDR or a DDNS host name (resolved every 5 minutes).\n")
	w(yamlList("allowlist", c.Allowlist))
	w("# Text file with more allowlist entries, one per line (# comments allowed), added to the list above.\n")
	w("# Relative to the plugin folder or absolute. Created if missing; reloaded within seconds when it changes.\n")
	w("allowlist_file: " + yamlStr(c.AllowlistFile) + "\n")
	w("\n# Always blocked: IPs or CIDRs.\n")
	w(yamlList("manual_blocklist", c.ManualBlocklist))
	w("# Text file with more blocked IPs/CIDRs, one per line (# comments allowed), added to the list above.\n")
	w("# Relative to the plugin folder or absolute. Created if missing; reloaded within seconds when it changes.\n")
	w("manual_blocklist_file: " + yamlStr(c.ManualBlocklistFile) + "\n")

	w("\n# Block page. Order: block_page_url (redirect) > DATASHIELD_BLOCK_PAGE (environment) >\n")
	w("# block_page_file > block.html next to the plugin > the built-in page.\n")
	w("# block_page_file: a custom .html page, relative to the plugin folder or absolute.\n")
	w("block_page_file: " + yamlStr(c.BlockPageFile) + "\n")
	w("# block_page_url: blocked visitors are redirected (302) to this http(s) URL, with ?ip=&host=&reason=&time=\n")
	w("# added (reason is \"list\" or \"manual\"). Example: \"https://blocked.example.com/locked.php\".\n")
	w("block_page_url: " + yamlStr(c.BlockPageURL) + "\n")

	w("\n# Alerts when a list has not updated for a long time.\n")
	w("alert_banner: " + strconv.FormatBool(c.bannerOn()) + "\n")
	return []byte(b.String())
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
