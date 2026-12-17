package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func serveBlock(e *engine) (code int, body string) {
	e.page.invalidate() // force a re-check instead of waiting for the interval
	rec := httptest.NewRecorder()
	e.blockHandler(rec, httptest.NewRequest(http.MethodGet, "/block/", nil))
	return rec.Code, rec.Body.String()
}

func writePage(t *testing.T, path, content string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestBlockPageBuiltinByDefault(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	code, body := serveBlock(e)
	if code != http.StatusForbidden || !isBuiltinPage(body) {
		t.Fatalf("got %d / %q, want 403 with the built-in page", code, body)
	}
	if st := e.page.status(); st.Source != "built-in" || st.Error != "" {
		t.Fatalf("unexpected status %+v", st)
	}
}

func TestBlockPageDefaultFileAndLiveEdit(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	p := filepath.Join(e.dir, defaultBlockPageFile)

	writePage(t, p, "<h1>Custom one</h1>")
	if _, body := serveBlock(e); body != "<h1>Custom one</h1>" {
		t.Fatalf("default block.html not served: %q", body)
	}
	if st := e.page.status(); st.Source != "file" || st.Origin != "default file" {
		t.Fatalf("status %+v", st)
	}

	writePage(t, p, "<h1>Custom two, longer</h1>")
	if _, body := serveBlock(e); body != "<h1>Custom two, longer</h1>" {
		t.Fatalf("edit not picked up: %q", body)
	}

	os.Remove(p) // deleting the file falls back silently to the built-in page
	if _, body := serveBlock(e); !isBuiltinPage(body) {
		t.Fatalf("expected built-in page after removing block.html, got %q", body)
	}
	if st := e.page.status(); st.Error != "" {
		t.Fatalf("a missing optional default file must not be an error: %+v", st)
	}
}

func TestBlockPageConfigRelativeAbsoluteAndEnvPrecedence(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	writePage(t, filepath.Join(e.dir, "mine.html"), "relative page")
	abs := filepath.Join(t.TempDir(), "elsewhere.htm")
	writePage(t, abs, "absolute page")
	writePage(t, filepath.Join(e.dir, defaultBlockPageFile), "default page")

	set := func(v string) {
		t.Helper()
		if _, err := e.update(func(c *config) error { c.BlockPageFile = v; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	set("mine.html")
	if _, body := serveBlock(e); body != "relative page" {
		t.Fatalf("config relative path: %q", body)
	}
	set(abs)
	if _, body := serveBlock(e); body != "absolute page" {
		t.Fatalf("config absolute path: %q", body)
	}
	t.Setenv(blockPageEnv, "mine.html")
	if _, body := serveBlock(e); body != "relative page" {
		t.Fatalf("env var must win over config: %q", body)
	}
	if st := e.page.status(); st.Origin != "environment" {
		t.Fatalf("origin = %q, want environment", st.Origin)
	}
	t.Setenv(blockPageEnv, "")
	set("") // empty config -> default block.html again
	if _, body := serveBlock(e); body != "default page" {
		t.Fatalf("default file after clearing config: %q", body)
	}
}

func TestBlockPageBadFilesFallBackAndReportError(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	setFile := func(v string) {
		if _, err := e.update(func(c *config) error { c.BlockPageFile = v; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	writePage(t, filepath.Join(e.dir, "empty.html"), "")
	writePage(t, filepath.Join(e.dir, "huge.html"), strings.Repeat("x", maxBlockPageBytes+1))
	if err := os.Mkdir(filepath.Join(e.dir, "dir.html"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, file := range map[string]string{"missing": "nope.html", "empty": "empty.html", "too big": "huge.html", "directory": "dir.html"} {
		setFile(file)
		code, body := serveBlock(e)
		if code != http.StatusForbidden || !isBuiltinPage(body) {
			t.Errorf("%s: must still answer 403 with the built-in page, got %d %q", name, code, clip(body, 40))
		}
		if st := e.page.status(); st.Source != "built-in" || st.Error == "" {
			t.Errorf("%s: expected a reported error, got %+v", name, st)
		}
	}
	// A default block.html that exists but is unusable is reported too.
	setFile("")
	writePage(t, filepath.Join(e.dir, defaultBlockPageFile), "")
	serveBlock(e)
	if st := e.page.status(); st.Error == "" {
		t.Errorf("empty default block.html should be reported: %+v", st)
	}
}

func TestBlockPageOnlyHTMLFilesAreAccepted(t *testing.T) {
	e := newTestEngine(t)
	rec := httptest.NewRecorder()
	e.settingsHandler(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(`{"block_page_file":"/etc/passwd"}`)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("non-html block page accepted: %d", rec.Code)
	}
	rec = httptest.NewRecorder()
	e.settingsHandler(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(`{"block_page_file":" pages/blocked.HTML "}`)))
	if rec.Code != http.StatusOK || e.config().BlockPageFile != "pages/blocked.HTML" {
		t.Fatalf("html page rejected or not trimmed: %d %q", rec.Code, e.config().BlockPageFile)
	}
	// Hand-edited config.json with a bad extension is ignored on load.
	if err := os.WriteFile(filepath.Join(e.dir, configFile), []byte(`{"block_page_file":"secrets.txt"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	e2 := newEngine(e.dir)
	e2.load()
	if e2.config().BlockPageFile != "" {
		t.Fatalf("non-html block_page_file survived load: %q", e2.config().BlockPageFile)
	}
}

func TestBlockPagePreviewAndTemplateDownload(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	writePage(t, filepath.Join(e.dir, defaultBlockPageFile), "<script>alert(1)</script>mine")

	rec := httptest.NewRecorder()
	e.blockPageHandler(rec, httptest.NewRequest(http.MethodGet, "/api/block-page", nil))
	if !strings.Contains(rec.Body.String(), "mine") || rec.Header().Get("Content-Security-Policy") != "sandbox" {
		t.Fatalf("preview must serve the custom page sandboxed: %q %v", rec.Body.String(), rec.Header())
	}
	rec = httptest.NewRecorder()
	e.blockPageHandler(rec, httptest.NewRequest(http.MethodGet, "/api/block-page?default=1", nil))
	if rec.Body.String() != builtinBlockPage || !strings.Contains(rec.Header().Get("Content-Disposition"), defaultBlockPageFile) {
		t.Fatalf("template download wrong: %v", rec.Header())
	}
	rec = httptest.NewRecorder()
	e.blockPageHandler(rec, httptest.NewRequest(http.MethodPost, "/api/block-page", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST should be rejected: %d", rec.Code)
	}
}

func TestSettingsChangeAppliesToBlockPageImmediately(t *testing.T) {
	t.Setenv(blockPageEnv, "")
	e := newTestEngine(t)
	writePage(t, filepath.Join(e.dir, "a.html"), "page A")
	post := func(body string) {
		rec := httptest.NewRecorder()
		e.settingsHandler(rec, httptest.NewRequest(http.MethodPost, "/api/settings", strings.NewReader(body)))
		if rec.Code != http.StatusOK {
			t.Fatalf("settings: %d %s", rec.Code, rec.Body.String())
		}
	}
	post(`{"block_page_file":"a.html"}`)
	rec := httptest.NewRecorder()
	e.blockHandler(rec, httptest.NewRequest(http.MethodGet, "/block/", nil)) // no forced re-check here
	if rec.Body.String() != "page A" {
		t.Fatalf("saved setting not applied immediately: %q", rec.Body.String())
	}
	post(`{"block_page_file":""}`)
	rec = httptest.NewRecorder()
	e.blockHandler(rec, httptest.NewRequest(http.MethodGet, "/block/", nil))
	if !isBuiltinPage(rec.Body.String()) {
		t.Fatalf("cleared setting not applied immediately: %q", rec.Body.String())
	}
}

// isBuiltinPage reports whether body is the built-in page after placeholder substitution.
func isBuiltinPage(body string) bool {
	return strings.Contains(body, "identified as a threat by the Data-Shield security filter")
}
