package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func blockedBy(e *engine, ip string) (string, bool) {
	_, reason, blocked := e.evaluate(ip+":1", nil)
	return reason, blocked
}

func TestManualBlocklistFileIsMergedWithInlineList(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "manual.txt", "# my list\n198.51.100.7   # scanner\n\n203.0.113.0/24\nnot-an-ip\n10.0.0.0/4\n198.51.100.7\n")
	writeConfig(t, dir, configFile, `
blocklist_urls: ["http://127.0.0.1:1/x.txt"]
manual_blocklist: ["192.0.2.50"]
manual_blocklist_file: "manual.txt"
`)
	e := loadFrom(t, dir)
	for _, ip := range []string{"198.51.100.7", "203.0.113.99", "192.0.2.50"} {
		if reason, ok := blockedBy(e, ip); !ok || reason != "manual" {
			t.Errorf("%s: blocked=%v reason=%q", ip, ok, reason)
		}
	}
	if _, ok := blockedBy(e, "198.51.100.8"); ok {
		t.Error("unlisted IP blocked")
	}
	st := e.userFileStatuses()
	if len(st) != 1 || st[0].Key != "manual_blocklist_file" || st[0].Entries != 2 || st[0].Ignored != 2 || st[0].Error != "" {
		t.Fatalf("status = %+v", st)
	}
	if len(st[0].Samples) != 2 || !strings.HasPrefix(st[0].Samples[0], "line 5: not-an-ip") {
		t.Fatalf("samples = %v", st[0].Samples)
	}
}

func TestAllowlistFileAcceptsHostNamesAndWinsOverLists(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, "allow.txt", "203.0.113.7\nHome.Example.com # ddns\n")
	writeConfig(t, dir, configFile, `
blocklist_urls: ["http://127.0.0.1:1/x.txt"]
manual_blocklist: ["203.0.113.7"]
allowlist_file: "allow.txt"
`)
	e := loadFrom(t, dir)
	if _, ok := blockedBy(e, "203.0.113.7"); ok {
		t.Error("allowlisted IP from file was blocked")
	}
	hosts := e.allowHostStatus()
	if len(hosts) != 1 || hosts[0].Host != "home.example.com" {
		t.Fatalf("hosts = %+v", hosts)
	}
}

func TestListFileIsReloadedWhenItChanges(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "manual.txt")
	writeConfig(t, dir, "manual.txt", "198.51.100.7\n")
	writeConfig(t, dir, configFile, "blocklist_urls: [\"http://127.0.0.1:1/x.txt\"]\nmanual_blocklist_file: manual.txt\n")
	e := loadFrom(t, dir)

	if err := os.WriteFile(p, []byte("198.51.100.7\n198.51.100.9\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	future := time.Now().Add(2 * time.Second)
	os.Chtimes(p, future, future)
	if !e.manualFile.check() {
		t.Fatal("change not detected")
	}
	e.cfgMu.Lock()
	e.apply(e.cfg)
	e.cfgMu.Unlock()
	if _, ok := blockedBy(e, "198.51.100.9"); !ok {
		t.Fatal("new entry not active")
	}
	if e.manualFile.check() {
		t.Fatal("unchanged file reported as changed")
	}
}

func TestMissingOrBrokenFileKeepsLastGoodEntries(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "manual.txt")
	writeConfig(t, dir, "manual.txt", "198.51.100.7\n")
	writeConfig(t, dir, configFile, "blocklist_urls: [\"http://127.0.0.1:1/x.txt\"]\nmanual_blocklist_file: manual.txt\n")
	e := loadFrom(t, dir)

	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
	e.manualFile.mu.Lock()
	e.manualFile.tried = true // the plugin tries to recreate a missing file only once
	e.manualFile.mu.Unlock()
	if e.manualFile.check() {
		t.Fatal("a missing file must not change the entries")
	}
	if _, ok := blockedBy(e, "198.51.100.7"); !ok {
		t.Fatal("last good entries were dropped")
	}
	if st := e.userFileStatuses(); st[0].Error != "file not found" || st[0].Entries != 1 {
		t.Fatalf("status = %+v", st)
	}
	// A directory in its place is rejected too.
	if err := os.Mkdir(p, 0o755); err != nil {
		t.Fatal(err)
	}
	e.manualFile.check()
	if st := e.userFileStatuses(); !strings.Contains(st[0].Error, "regular file") {
		t.Fatalf("status = %+v", st)
	}
}

func TestMissingListFileIsCreatedWithAComment(t *testing.T) {
	dir := t.TempDir()
	writeConfig(t, dir, configFile, "blocklist_urls: [\"http://127.0.0.1:1/x.txt\"]\nmanual_blocklist_file: lists/manual.txt\nallowlist_file: allow.txt\n")
	e := loadFrom(t, dir)
	if _, err := os.Stat(filepath.Join(dir, "allow.txt")); err != nil {
		t.Fatalf("allow.txt not created: %v", err)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "allow.txt"))
	if !strings.HasPrefix(string(b), "# Allowlist") {
		t.Fatalf("content = %q", b)
	}
	// The folder "lists" does not exist and is not created.
	if _, err := os.Stat(filepath.Join(dir, "lists")); err == nil {
		t.Fatal("folder created")
	}
	var found bool
	for _, st := range e.userFileStatuses() {
		if st.Key == "manual_blocklist_file" {
			found = st.Error == "file not found"
		}
	}
	if !found {
		t.Fatalf("status = %+v", e.userFileStatuses())
	}
}

func TestListFileStatusAndDefaultConfig(t *testing.T) {
	dir := t.TempDir()
	e := loadFrom(t, dir) // creates the commented default config.yaml
	b, _ := os.ReadFile(filepath.Join(dir, configFile))
	for _, want := range []string{"allowlist_file: \"\"", "manual_blocklist_file: \"\""} {
		if !strings.Contains(string(b), want) {
			t.Errorf("default config lacks %s", want)
		}
	}
	rr := httptest.NewRecorder()
	e.statusHandler(rr, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	var st statusResponse
	if err := json.Unmarshal(rr.Body.Bytes(), &st); err != nil || st.UserFiles == nil || len(st.UserFiles) != 0 {
		t.Fatalf("user_files = %v err=%v", st.UserFiles, err)
	}
}

func TestListFileAbsolutePathAndOversizeEntries(t *testing.T) {
	dir := t.TempDir()
	other := t.TempDir()
	abs := filepath.Join(other, "m.txt")
	if err := os.WriteFile(abs, []byte("198.51.100.7\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	writeConfig(t, dir, configFile, "blocklist_urls: [\"http://127.0.0.1:1/x.txt\"]\nmanual_blocklist_file: \""+abs+"\"\n")
	e := loadFrom(t, dir)
	if _, ok := blockedBy(e, "198.51.100.7"); !ok {
		t.Fatal("absolute path not used")
	}
}

func TestStatusListsTheEntriesOfTheFiles(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := 0; i < userListShown+20; i++ {
		fmt.Fprintf(&b, "198.51.%d.%d\n", i/256, i%256)
	}
	writeConfig(t, dir, "m.txt", b.String())
	writeConfig(t, dir, configFile, "blocklist_urls: [\"http://127.0.0.1:1/x.txt\"]\nmanual_blocklist_file: m.txt\n")
	e := loadFrom(t, dir)
	st := e.userFileStatuses()
	if len(st) != 1 || st[0].Entries != userListShown+20 || len(st[0].Items) != userListShown || st[0].Items[0] != "198.51.0.0" {
		t.Fatalf("status = entries %d items %d", st[0].Entries, len(st[0].Items))
	}
}
