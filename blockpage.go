package main

import (
	"fmt"
	"html"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// blockPageEnv overrides the configured page. It is read from Zoraxy's own environment
	// (plugins inherit it), e.g. the `environment:` section of a Docker container.
	blockPageEnv = "DATASHIELD_BLOCK_PAGE"
	// defaultBlockPageFile is used automatically when it exists next to the plugin binary.
	defaultBlockPageFile = "block.html"

	maxBlockPageBytes   = 1 << 20 // 1 MiB
	blockPageRecheckGap = 5 * time.Second
)

// builtinBlockPage is served when no custom page is configured or the custom one cannot be used.
const builtinBlockPage = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>403 Forbidden</title>
  <style>
    body { font-family: sans-serif; max-width: 600px; margin: 4rem auto; text-align: center; }
    h1 { color: #c0392b; }
    p { color: #555; margin-top: 1rem; }
  </style>
</head>
<body>
  <h1>403 Forbidden</h1>
  <p>Your IP address has been identified as a threat by the Data-Shield security filter and access has been denied.</p>
  <p><small>IP: {{IP}} &middot; {{TIME}}</small></p>
</body>
</html>`

type blockPageInfo struct {
	Source string `json:"source"` // "built-in" or "file"
	Path   string `json:"path,omitempty"`
	Origin string `json:"origin,omitempty"` // "environment", "config" or "default file"
	Error  string `json:"error,omitempty"`
}

// blockPage serves the 403 page. A custom HTML file is cached in memory and re-checked at most
// every few seconds, so edits are picked up without restarting and a flood of blocked requests
// never causes a disk read per request.
type blockPage struct {
	e *engine

	mu      sync.Mutex
	checked time.Time
	info    blockPageInfo
	data    []byte
	modTime time.Time
	size    int64
	lastLog string
}

func newBlockPage(e *engine) *blockPage { return &blockPage{e: e} }

// resolve picks the page location by precedence: environment variable, config, default file.
func (b *blockPage) resolve() (path, origin string, explicit bool) {
	if v := strings.TrimSpace(os.Getenv(blockPageEnv)); v != "" {
		return b.abs(v), "environment", true
	}
	if v := strings.TrimSpace(b.e.config().BlockPageFile); v != "" {
		return b.abs(v), "config", true
	}
	return b.abs(defaultBlockPageFile), "default file", false
}

func (b *blockPage) abs(p string) string {
	if filepath.IsAbs(p) {
		return filepath.Clean(p)
	}
	return b.e.path(p)
}

func validBlockPageName(p string) error {
	switch strings.ToLower(filepath.Ext(p)) {
	case ".html", ".htm":
		return nil
	}
	return fmt.Errorf("the block page must be an .html or .htm file")
}

// get returns the page to serve and refreshes the cache if the check interval has elapsed.
func (b *blockPage) get() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.checked.IsZero() && time.Since(b.checked) < blockPageRecheckGap {
		return b.pageLocked()
	}
	b.checked = time.Now()
	b.reloadLocked()
	return b.pageLocked()
}

func (b *blockPage) pageLocked() []byte {
	if b.data != nil {
		return b.data
	}
	return []byte(builtinBlockPage)
}

func (b *blockPage) fail(info blockPageInfo, explicit bool, err error) {
	b.data, b.modTime, b.size = nil, time.Time{}, 0
	if !explicit {
		b.info = blockPageInfo{Source: "built-in"} // optional default file simply not present
		return
	}
	info.Source, info.Error = "built-in", err.Error()
	b.info = info
	if msg := info.Path + ": " + info.Error; msg != b.lastLog { // log each distinct problem once
		b.lastLog = msg
		log.Printf("[datashield] Custom block page unusable, serving the built-in page (%s)", msg)
	}
}

func (b *blockPage) reloadLocked() {
	path, origin, explicit := b.resolve()
	info := blockPageInfo{Path: path, Origin: origin}

	if err := validBlockPageName(path); err != nil {
		b.fail(info, explicit, err)
		return
	}
	st, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) && !explicit {
			b.fail(info, false, err)
			return
		}
		b.fail(info, explicit, fmt.Errorf("cannot read file: %v", strings.ReplaceAll(err.Error(), path, filepath.Base(path))))
		return
	}
	explicit = true // the file exists, so any problem with it is worth reporting
	if st.IsDir() || st.Size() > maxBlockPageBytes {
		b.fail(info, explicit, fmt.Errorf("must be a regular file of at most %d KiB", maxBlockPageBytes>>10))
		return
	}
	if b.data != nil && b.info.Path == path && st.ModTime().Equal(b.modTime) && st.Size() == b.size {
		return // unchanged
	}
	data, err := os.ReadFile(path)
	if err != nil {
		b.fail(info, explicit, fmt.Errorf("cannot read file: %v", strings.ReplaceAll(err.Error(), path, filepath.Base(path))))
		return
	}
	if len(data) == 0 {
		b.fail(info, explicit, fmt.Errorf("file is empty"))
		return
	}
	b.data, b.modTime, b.size = data, st.ModTime(), st.Size()
	info.Source = "file"
	b.info = info
	b.lastLog = ""
	log.Printf("[datashield] Using custom block page %s (%s, %d bytes)", filepath.Base(path), origin, len(data))
}

// invalidate makes the next request re-resolve and re-read the page (used after settings change).
func (b *blockPage) invalidate() {
	b.mu.Lock()
	b.checked = time.Time{}
	b.mu.Unlock()
}

// status refreshes the cache (so the UI reflects the current configuration) and reports it.
func (b *blockPage) status() blockPageInfo {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.checked = time.Now()
	b.reloadLocked()
	if b.info.Source == "" {
		b.info.Source = "built-in"
	}
	return b.info
}

// blockHandler is called by Zoraxy when sniffHandler returns SniffResultAccept.
func (e *engine) blockHandler(w http.ResponseWriter, r *http.Request) {
	info, _ := e.pend.take(r.Header.Get("X-Zoraxy-RequestID"))
	ip := info.IP
	if ip == "" {
		ip = "-"
		if a, ok := forwardedIP(r.Header, e.trusted.Load()); ok {
			ip = a.String()
		}
	}
	now := time.Now()
	if u := e.config().BlockPageURL; u != "" && !sameHost(u, r.Host) {
		if target, ok := redirectTarget(u, info.IP, r.Host, info.Reason, now); ok {
			w.Header().Set("Location", target)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusFound)
			return
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusForbidden)
	w.Write(renderBlockPage(e.page.get(), ip, r.Host, now))
}

// renderBlockPage fills the placeholders {{IP}}, {{HOST}} and {{TIME}} (UTC) of a block page.
// Values are HTML-escaped; pages without placeholders are served unchanged.
func renderBlockPage(page []byte, ip, host string, t time.Time) []byte {
	return []byte(strings.NewReplacer(
		"{{IP}}", html.EscapeString(ip),
		"{{HOST}}", html.EscapeString(clip(host, 120)),
		"{{TIME}}", t.UTC().Format("2006-01-02 15:04:05 UTC"),
	).Replace(string(page)))
}

// blockPageHandler (GET) previews the page currently in use, or with ?default=1 downloads the
// built-in page as a starting template.
func (e *engine) blockPageHandler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.Query().Get("default") == "1" {
		w.Header().Set("Content-Disposition", `attachment; filename="`+defaultBlockPageFile+`"`)
		w.Write([]byte(builtinBlockPage))
		return
	}
	// Previews run sandboxed: scripts in a custom page cannot touch the plugin UI.
	w.Header().Set("Content-Security-Policy", "sandbox")
	e.page.status()
	w.Write(renderBlockPage(e.page.get(), "203.0.113.10", "example.com", time.Now()))
}
