package main

import (
	"testing"

	plugin "github.com/yax/zoraxy-datashield-blocklist/mod/zoraxy_plugin"
)

func newTestEngine(t *testing.T) *engine {
	t.Helper()
	e := newEngine(t.TempDir())
	e.load()
	return e
}

func TestSniffHandler(t *testing.T) {
	e := newTestEngine(t)
	if _, err := e.update(func(c *config) error {
		c.ManualBlocklist = []string{"8.8.8.8"}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	req := func(remote string) *plugin.DynamicSniffForwardRequest {
		return &plugin.DynamicSniffForwardRequest{RemoteAddr: remote, Hostname: "example.com", RequestURI: "/login?token=secret"}
	}
	if got := e.sniffHandler(req("8.8.8.8:1234")); got != plugin.SniffResultAccept {
		t.Fatalf("blocked IP: got %v, want Accept", got)
	}
	if got := e.sniffHandler(req("1.1.1.1:1234")); got != plugin.SniffResultSkip {
		t.Fatalf("clean IP: got %v, want Skip", got)
	}
	if got := e.sniffHandler(req("garbage")); got != plugin.SniffResultSkip {
		t.Fatalf("unparseable address: got %v, want Skip", got)
	}
	if e.blocked.Load() != 1 {
		t.Fatalf("blocked counter = %d, want 1", e.blocked.Load())
	}
	ev := e.recentBlocks()
	if len(ev) != 1 || ev[0].IP != "8.8.8.8" || ev[0].Path != "/login" || ev[0].Reason != "manual" {
		t.Fatalf("unexpected recent blocks: %+v", ev)
	}
}
