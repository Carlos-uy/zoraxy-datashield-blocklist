package main

import (
	"bufio"
	"context"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"
)

// User list files: manual_blocklist_file and allowlist_file point to plain text files with one
// entry per line ('#' starts a comment). They are added to the inline lists of config.yaml and,
// unlike config.yaml, are watched and reloaded within a few seconds without restarting the plugin.
// A file that disappears or cannot be read never empties the list: the last good entries stay.

const (
	userListMaxBytes   = 8 << 20
	userListMaxEntries = 200000
	userListRecheck    = 5 * time.Second
	maxBadSamples      = 5
	userListShown      = 500 // entries of a file returned by /api/status
)

type userList struct {
	key        string // config key, shown in the UI and the log
	allowNames bool   // host names are valid entries (allowlist)
	header     string // comment written at the top of a newly created file

	mu      sync.Mutex
	conf    string // path as written in config.yaml
	path    string // resolved path
	tried   bool   // creation of a missing file was already attempted
	mtime   time.Time
	size    int64
	entries []string
	ignored int
	samples []string
	loaded  time.Time
	err     string
}

type userFileStatus struct {
	Key     string    `json:"key"`
	Path    string    `json:"path"`
	Entries int       `json:"entries"`
	Ignored int       `json:"ignored"`
	Samples []string  `json:"samples"`
	Items   []string  `json:"items"` // first userListShown entries, for the UI
	Loaded  time.Time `json:"loaded"`
	Error   string    `json:"error,omitempty"`
}

func newUserList(key string, allowNames bool, header string) *userList {
	return &userList{key: key, allowNames: allowNames, header: header}
}

// setPath points the list at conf (relative paths are relative to dir). A different path drops
// everything read from the previous one.
func (l *userList) setPath(dir, conf string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if conf == l.conf {
		return
	}
	l.conf, l.path, l.tried = conf, "", false
	l.mtime, l.size, l.entries, l.ignored, l.samples, l.loaded, l.err = time.Time{}, 0, nil, 0, nil, time.Time{}, ""
	if conf == "" {
		return
	}
	if filepath.IsAbs(conf) {
		l.path = filepath.Clean(conf)
	} else {
		l.path = filepath.Join(dir, conf)
	}
}

func (l *userList) snapshot() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.entries
}

func (l *userList) status() (userFileStatus, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conf == "" {
		return userFileStatus{}, false
	}
	shown := l.entries
	if len(shown) > userListShown {
		shown = shown[:userListShown]
	}
	return userFileStatus{
		Key: l.key, Path: l.conf, Entries: len(l.entries), Ignored: l.ignored,
		Samples: append([]string{}, l.samples...), Items: append([]string{}, shown...),
		Loaded: l.loaded, Error: l.err,
	}, true
}

func (l *userList) fail(msg string) {
	if l.err != msg {
		log.Printf("[datashield] %s %s: %s (keeping the %d entries already loaded)", l.key, l.conf, msg, len(l.entries))
	}
	l.err = msg
}

// check reads the file if it is new or changed. It returns true when the entries changed.
func (l *userList) check() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.path == "" {
		return false
	}
	st, err := os.Stat(l.path)
	if os.IsNotExist(err) && !l.tried {
		l.tried = true
		l.create()
		st, err = os.Stat(l.path)
	}
	if err != nil {
		if os.IsNotExist(err) {
			l.fail("file not found")
		} else {
			l.fail("cannot be read")
		}
		return false
	}
	if !st.Mode().IsRegular() || st.Size() > userListMaxBytes {
		l.fail(fmt.Sprintf("must be a regular file of at most %d MiB", userListMaxBytes>>20))
		return false
	}
	if l.err == "" && !l.loaded.IsZero() && st.ModTime().Equal(l.mtime) && st.Size() == l.size {
		return false
	}
	f, err := os.Open(l.path)
	if err != nil {
		l.fail("cannot be read")
		return false
	}
	defer f.Close()

	var entries []string
	seen := map[string]struct{}{}
	ignored, over := 0, false
	var samples []string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		entry := ""
		if p, perr := parseEntry(fields[0]); perr == nil {
			entry = canonical(p)
		} else if l.allowNames {
			if h, ok := normalizeHostname(fields[0]); ok {
				entry = h
			}
		}
		if entry == "" {
			ignored++
			if len(samples) < maxBadSamples {
				samples = append(samples, fmt.Sprintf("line %d: %s", n, clipRunes(fields[0], 60)))
			}
			continue
		}
		if _, dup := seen[entry]; dup {
			continue
		}
		if len(entries) >= userListMaxEntries {
			over = true
			break
		}
		seen[entry] = struct{}{}
		entries = append(entries, entry)
	}
	if err := sc.Err(); err != nil {
		l.fail("cannot be read: " + err.Error())
		return false
	}

	changed := !slices.Equal(entries, l.entries) || l.loaded.IsZero()
	l.entries, l.ignored, l.samples = entries, ignored, samples
	l.mtime, l.size, l.loaded, l.err = st.ModTime(), st.Size(), time.Now(), ""
	if over {
		l.err = fmt.Sprintf("only the first %d entries are used", userListMaxEntries)
	}
	if changed {
		log.Printf("[datashield] %s %s: %d entries loaded (%d ignored)", l.key, l.conf, len(entries), ignored)
	}
	return changed
}

// create writes an empty, commented file when the configured one does not exist yet, so there is
// something to edit and back up. A missing folder is not created.
func (l *userList) create() {
	if _, err := os.Stat(filepath.Dir(l.path)); err != nil {
		return
	}
	f, err := os.OpenFile(l.path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	if _, err := f.WriteString(l.header); err == nil {
		log.Printf("[datashield] Created %s for %s", l.conf, l.key)
	}
}

const manualFileHeader = `# Manual blocklist: always blocked.
# One IP or CIDR per line; everything after # is a comment, for example:
#   198.51.100.7            # scanner
#   203.0.113.0/24
# Changes are picked up within a few seconds, no restart needed.
`

const allowFileHeader = `# Allowlist: never blocked, whatever the lists say.
# One IP, CIDR or host name (resolved every 5 minutes) per line; everything after # is a comment:
#   203.0.113.7
#   192.0.2.0/24
#   home.example.com
# Changes are picked up within a few seconds, no restart needed.
`

// mergeEntries returns the inline entries followed by those of the file, without duplicates.
func mergeEntries(inline, file []string) []string {
	if len(file) == 0 {
		return inline
	}
	out := make([]string, 0, len(inline)+len(file))
	seen := make(map[string]struct{}, len(inline)+len(file))
	for _, list := range [][]string{inline, file} {
		for _, s := range list {
			if _, dup := seen[s]; !dup {
				seen[s] = struct{}{}
				out = append(out, s)
			}
		}
	}
	return out
}

// loadUserFiles points both lists at the configured files and reads them once.
func (e *engine) loadUserFiles(c config) {
	e.manualFile.setPath(e.dir, c.ManualBlocklistFile)
	e.allowFile.setPath(e.dir, c.AllowlistFile)
	e.manualFile.check()
	e.allowFile.check()
}

// userFilesLoop reloads the list files when they change.
func (e *engine) userFilesLoop(ctx context.Context) {
	t := time.NewTicker(userListRecheck)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		m, a := e.manualFile.check(), e.allowFile.check()
		if m || a {
			e.cfgMu.Lock()
			e.apply(e.cfg)
			e.cfgMu.Unlock()
		}
	}
}

func (e *engine) userFileStatuses() []userFileStatus {
	out := []userFileStatus{}
	for _, l := range []*userList{e.manualFile, e.allowFile} {
		if st, ok := l.status(); ok {
			out = append(out, st)
		}
	}
	return out
}

// clipRunes shortens s to at most n runes without splitting a UTF-8 sequence.
func clipRunes(s string, n int) string {
	if r := []rune(s); len(r) > n {
		return string(r[:n])
	}
	return s
}
