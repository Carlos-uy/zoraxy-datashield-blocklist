# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project Overview

Zoraxy plugin that blocks incoming connections whose IP is listed in the [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) (~100k IPs) and any extra user-configured lists.

The plugin integrates with [Zoraxy](https://zoraxy.aroz.org/) using **Dynamic Capture mode**: Zoraxy calls `/sniff` for every request, and the plugin returns accept (block) or skip (allow) based on a fast in-memory lookup.

## Build & Test

```bash
CGO_ENABLED=0 go build -o datashield-blocklist .   # Static build (what CI releases)
./datashield-blocklist -introspect                 # Verify plugin metadata JSON
go vet ./...                                       # Lint
go test -race ./...                                # Tests
```

To run locally without Zoraxy (from an empty scratch directory, since it writes config/cache there):
`./datashield-blocklist -configure='{"port":18181}'`, then use `/ui/api/*` and POST a JSON `DynamicSniffForwardRequest` to `/sniff/`.

To install into Zoraxy, place the compiled binary in Zoraxy's `plugins/datashield-blocklist/` directory.

## Architecture

```
main.go                   # Plugin spec, wiring, HTTP handlers (sniff, block page, UI API)
allowhosts.go             # Allowlist host names (DDNS): validation, periodic resolution, last-good fallback
alerts.go                 # Stale-list detection, banner/log + ntfy channels, ntfy test handler
engine.go                 # engine: state, refresh/download, cache, client IP resolution, decision, stats
ipset.go                  # ipSet (exact addrs + per-prefix-length maps), entry/list parsing, isPrivate
config.go                 # config.json model, normalization/migration, atomic file writes, URL helpers
blockpage.go              # Block page: built-in page, custom .html file (env > config > block.html), cached + live reload
ui/index.html             # Plugin UI (embedded via //go:embed ui)
mod/zoraxy_plugin/        # Zoraxy plugin library (copied verbatim from Zoraxy source)
```

### How the plugin works

1. On startup: `plugin.ServeAndRecvSpec` handles `-introspect` (prints JSON + exits) or `-configure` (receives port from Zoraxy). Only after that is the engine created.
2. `engine.load()` reads `config.json`, the cached lists in `cache/` and `stats.json` (no network), so protection starts immediately. A background `refreshAll` then downloads lists; `refreshLoop` repeats it every `refresh_minutes`.
3. The HTTP server runs on `127.0.0.1:<port>` with:
   - `/sniff/` — `engine.sniffHandler`: resolves the client IP (`clientIP`), skips private ranges and allowlisted IPs, checks the manual list and every source set, records the block, returns `SniffResultAccept` to block or `SniffResultSkip`.
   - `/block/` — `engine.blockHandler`: writes the 403 page from `blockPage` (counting happens in the sniff handler).
   - `/ui/` — embedded UI plus JSON API (all state-changing endpoints are POST-only):
     - `GET /ui/api/status` — sources (count/updated/error), settings, manual/allow/trusted lists, counters, recent blocks, top IPs
     - `POST /ui/api/refresh` — forced full re-download (ignores ETags)
     - `POST /ui/api/settings` — JSON body `{blocklist_urls, refresh_minutes, min_valid_entries, trusted_proxies, block_page_file}` plus optional `alert_banner`, `alert_ntfy`, `ntfy_url`, `ntfy_token`, `alert_title`, `alert_text`, `recover_title`, `recover_text` (omitted = unchanged, `""` clears/uses the default); empty `blocklist_urls` resets to the default list
     - `POST /ui/api/add-ip?ip=` / `remove-ip?ip=` — manual blocklist (IP or CIDR)
     - `POST /ui/api/ntfy-test` — sends a test message with the saved ntfy settings
     - `GET /ui/api/check-ip?ip=` — read-only: private / allowlisted / manual / which lists, and whether it would be blocked
     - `GET /ui/api/block-page` — sandboxed preview of the page in use; `?default=1` downloads the built-in template
     - `POST /ui/api/allow-add?ip=` / `allow-remove?ip=` — allowlist (IP, CIDR or host name)

### Key design choices

- **Lock-free hot path**: sources, manual list, allowlist and trusted proxies are immutable `*ipSet` values behind `atomic.Pointer`; updates build a new set and swap it. Config changes go through `engine.update`, which persists atomically and calls `apply`.
- **`ipSet`** keeps exact addresses in one map and CIDR prefixes in one map per prefix length (lookup cost = number of distinct prefix lengths). Prefixes broader than /8 (IPv4) or /16 (IPv6) are rejected everywhere (`parseEntry`) so a bad line cannot block/allow/trust everyone.
- **Per-source isolation**: each URL keeps its own last good `ipSet`, ETag and error; one failing list never drops another. A download must contain at least `min_valid_entries` valid entries to replace the active data. The default URL has official mirrors (`defaultMirrors`) tried in order on failure. Downloads are capped at 32 MiB; URLs are redacted (no query/credentials) in logs and errors.
- **Real client IP**: forwarding headers (`CF-Connecting-IP`, then `X-Forwarded-For` walked right-to-left skipping trusted hops, then `X-Real-IP`) are honoured only when the direct peer is in `trusted_proxies`.
- **Private/loopback/link-local/CGNAT** addresses are never blocked; the allowlist wins over every list.
- **Block page**: resolved as env `DATASHIELD_BLOCK_PAGE` → `block_page_file` → `block.html` → built-in. Only `.html`/`.htm`, max 1 MiB; cached in memory and re-checked at most every 5 s (`invalidate()` after settings changes). A configured/existing-but-unusable file falls back to the built-in page and is reported in `status.block_page.error`. Zoraxy runs plugins with the plugin folder as cwd and inherits its own environment (verified in Zoraxy `lifecycle.go`).
- Persisted files next to the binary: `config.json` (legacy single `blocklist_url` is migrated), `cache/`, `stats.json` (total + last 100 block events + top 500 IPs; saved at most once a minute when dirty and on shutdown).
- **Allowlist host names**: entries that are not IP/CIDR but valid DNS names are resolved by `allowResolveLoop` (startup, on change, every 5 min) into `allowDyn`; `isAllowed` checks static + dynamic sets. A failed lookup keeps the previous addresses. Blocklists and trusted proxies never accept names.
- **Alerts**: `alertLoop` (every 10 min) compares `staleSources` with the already announced set and notifies on transitions only. `alert_banner` (default on) controls the UI banner + log line; `alert_ntfy` the ntfy POST (headers `Title`, `Priority`, optional `Authorization: Bearer`). Custom ntfy texts (`alert_*`, `recover_*`, placeholders `{{LIST}}` `{{AGE}}` `{{ERROR}}`) are rendered by `alertTexts`/`recoverTexts`. The variables are declared once in `alertVars` (alerts.go), returned by `/api/status` as `alert_vars`, and the UI builds its "Insert variable" menus and help text from that list; to add one, add it to `alertVars` and return its value from `alertValues`/`recoverValues` (`TestAlertVarsDeclaredAndSubstituted` enforces it); titles go through `headerSafe` (control chars dropped, non-ASCII RFC 2047 encoded as the ntfy docs describe). The log/banner line always uses the default sentence. The token is never returned by the API (`ntfy_token_set` only) and `config.json` is written with mode 0600.
- **Block page placeholders**: `{{IP}}`, `{{HOST}}`, `{{TIME}}` are replaced (HTML-escaped) in `blockHandler` by `renderBlockPage`. The IP comes from forwarding headers via `forwardedIP` (the ingress peer is Zoraxy itself), `-` if none. The template download is served raw.

### Zoraxy plugin library

The files in `mod/zoraxy_plugin/` are copied verbatim from `github.com/tobychui/zoraxy/src/mod/plugins/zoraxy_plugin`. To update them, replace those files with the latest version from the Zoraxy repo and rebuild.

### Blocklist source

`defaultURL` in `config.go` points to the full list (`prod_data-shield_ipv4_blocklist.txt`) on GitHub raw. Upstream also publishes split lists (`prod_aa-data-shield_ipv4_blocklist.txt` … `prod_ad-…`) and mirrors on GitLab, Codeberg and Bitbucket.
