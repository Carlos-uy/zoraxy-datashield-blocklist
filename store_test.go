package main

import (
	"encoding/json"
	"flag"
	"os"
	"reflect"
	"strings"
	"testing"
)

// The Zoraxy plugin store (App Store -> Settings -> Add Source) reads a JSON array of
// {IconPath, PluginIntroSpect, DownloadURLs}. index.json is that file, .introspect feeds the
// official indexer, and both must always describe the version compiled into the binary.
//
// After changing pluginSpec (e.g. a version bump) run:
//
//	go test -run TestStoreFiles -update-store .
var updateStore = flag.Bool("update-store", false, "rewrite .introspect and index.json from pluginSpec")

const (
	releaseBase = "https://github.com/Carlos-uy/zoraxy-datashield-blocklist/releases/latest/download"
	iconURL     = "https://raw.githubusercontent.com/Carlos-uy/zoraxy-datashield-blocklist/refs/heads/main/icon.png"
	binaryName  = "datashield-blocklist" // release asset prefix, see .github/workflows/release.yaml
)

var storePlatforms = []string{"linux_386", "linux_amd64", "linux_arm", "linux_arm64", "linux_mipsle", "linux_riscv64", "windows_amd64"}

type storeEntry struct {
	IconPath         string            `json:"IconPath"`
	PluginIntroSpect any               `json:"PluginIntroSpect"`
	DownloadURLs     map[string]string `json:"DownloadURLs"`
}

func expectedStoreFiles(t *testing.T) (introspect, index []byte) {
	t.Helper()
	urls := map[string]string{}
	for _, p := range storePlatforms {
		name := binaryName + "_" + p
		if strings.HasPrefix(p, "windows_") {
			name += ".exe"
		}
		urls[p] = releaseBase + "/" + name
	}
	var err error
	if introspect, err = json.MarshalIndent(pluginSpec, "", " "); err != nil {
		t.Fatal(err)
	}
	entry := []storeEntry{{IconPath: iconURL, PluginIntroSpect: pluginSpec, DownloadURLs: urls}}
	if index, err = json.MarshalIndent(entry, "", " "); err != nil {
		t.Fatal(err)
	}
	return append(introspect, '\n'), append(index, '\n')
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatalf("invalid JSON: %v", err)
	}
	return reflect.DeepEqual(x, y)
}

func TestStoreFiles(t *testing.T) {
	wantIntro, wantIndex := expectedStoreFiles(t)
	if *updateStore {
		for path, data := range map[string][]byte{".introspect": wantIntro, "index.json": wantIndex} {
			if err := os.WriteFile(path, data, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.WriteFile(".releaseurl", []byte(releaseBase), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	for path, want := range map[string][]byte{".introspect": wantIntro, "index.json": wantIndex} {
		got, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if !sameJSON(t, got, want) {
			t.Errorf("%s is out of date with pluginSpec: run `go test -run TestStoreFiles -update-store .`", path)
		}
	}
	rel, err := os.ReadFile(".releaseurl")
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(rel)) != releaseBase {
		t.Errorf(".releaseurl = %q, want %q", rel, releaseBase)
	}
	// Zoraxy installs by plugin Name and refuses a duplicate ID: both must stay stable.
	if pluginSpec.ID != pluginID || pluginSpec.Name != "Data-Shield Blocklist" {
		t.Errorf("plugin ID/name changed (%q / %q): existing installs would break", pluginSpec.ID, pluginSpec.Name)
	}
}

// Every asset named in index.json must be produced by the release workflow.
func TestStoreAssetsMatchReleaseWorkflow(t *testing.T) {
	wf, err := os.ReadFile(".github/workflows/release.yaml")
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range storePlatforms {
		target := strings.Replace(p, "_", "/", 1)
		if !strings.Contains(string(wf), target) {
			t.Errorf("release workflow does not build %s", target)
		}
	}
	if !strings.Contains(string(wf), `PLUGIN="`+binaryName+`"`) {
		t.Errorf("release workflow asset prefix differs from %q", binaryName)
	}
}
