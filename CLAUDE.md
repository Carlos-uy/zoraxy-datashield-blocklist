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
alerts.go                 # Stale-list detection, banner + log alerts
engine.go                 # engine: state, refresh/download, cache, client IP resolution, decision, stats
ipset.go                  # ipSet (exact addrs + per-prefix-length maps), entry/list parsing, isPrivate
config.go                 # config.yaml model (loadConfig, normalization, config.json migration, commented default), atomic writes, URL helpers
userlists.go              # manual_blocklist_file / allowlist_file: parsing, hot reload (userList), merge into the effective lists
redirect.go               # block_page_url: validation, redirect target, sniff→block hand-over (pending store)
blockpage.go              # Block page: built-in page, custom .html file (env > config > block.html), cached + live reload
ui/index.html             # Plugin UI (embedded via //go:embed ui)
mod/zoraxy_plugin/        # Zoraxy plugin library (copied verbatim from Zoraxy source)
```

### How the plugin works

1. On startup: `plugin.ServeAndRecvSpec` handles `-introspect` (prints JSON + exits) or `-configure` (receives port from Zoraxy). Only after that is the engine created.
2. `engine.load()` reads `config.yaml` (migrating a legacy `config.json` once), the cached lists in `cache/` and `stats.json` (no network), so protection starts immediately. A background `refreshAll` then downloads lists; `refreshLoop` repeats it every `refresh_minutes`.
3. The HTTP server runs on `127.0.0.1:<port>` with:
   - `/sniff/` — `engine.sniffHandler`: resolves the client IP (`clientIP`), skips private ranges and allowlisted IPs, checks the manual list and every source set, records the block, returns `SniffResultAccept` to block or `SniffResultSkip`.
   - `/block/` — `engine.blockHandler`: writes the 403 page from `blockPage` (counting happens in the sniff handler).
   - `/ui/` — embedded UI plus JSON API (read-only: configuration is edited in `config.yaml`; the only POST is refresh):
     - `GET /ui/api/status` — sources (count/updated/error), configuration (read-only, plus config errors/warnings), manual/allow/trusted lists, counters, recent blocks, top IPs
     - `POST /ui/api/refresh` — forced full re-download (ignores ETags)
     - `GET /ui/api/check-ip?ip=` — read-only: private / allowlisted / manual / which lists, and whether it would be blocked
     - `GET /ui/api/block-page` — sandboxed preview of the page in use; `?default=1` downloads the built-in template

### Key design choices

- **Lock-free hot path**: sources, manual list, allowlist and trusted proxies are immutable `*ipSet` values behind `atomic.Pointer`; updates build a new set and swap it. The configuration is read from `config.yaml` at start (`loadConfig`, `KnownFields(true)`; a broken file falls back to defaults and is never overwritten, invalid entries are dropped and listed in `config_warnings`); there is no runtime write path (the list files above are only read).
- **`ipSet`** keeps exact addresses in one map and CIDR prefixes in one map per prefix length (lookup cost = number of distinct prefix lengths). Prefixes broader than /8 (IPv4) or /16 (IPv6) are rejected everywhere (`parseEntry`) so a bad line cannot block/allow/trust everyone.
- **Per-source isolation**: each URL keeps its own last good `ipSet`, ETag and error; one failing list never drops another. A download must contain at least `min_valid_entries` valid entries to replace the active data. The default URL has official mirrors (`defaultMirrors`) tried in order on failure. Downloads are capped at 32 MiB; URLs are redacted (no query/credentials) in logs and errors.
- **Real client IP**: forwarding headers (`CF-Connecting-IP`, then `X-Forwarded-For` walked right-to-left skipping trusted hops, then `X-Real-IP`) are honoured only when the direct peer is in `trusted_proxies`.
- **Private/loopback/link-local/CGNAT** addresses are never blocked; the allowlist wins over every list.
- **Block page**: resolved as env `DATASHIELD_BLOCK_PAGE` → `block_page_file` → `block.html` → built-in. Only `.html`/`.htm`, max 1 MiB; cached in memory and re-checked at most every 5 s (`invalidate()` after settings changes). A configured/existing-but-unusable file falls back to the built-in page and is reported in `status.block_page.error`. Zoraxy runs plugins with the plugin folder as cwd and inherits its own environment (verified in Zoraxy `lifecycle.go`).
- Persisted files next to the binary: `config.yaml` (created commented on first start; a legacy `config.json` is migrated once and then ignored), `cache/`, `stats.json` (total + last 100 block events + top 500 IPs; saved at most once a minute when dirty and on shutdown).
- **List files**: `manual_blocklist_file` / `allowlist_file` (text, one entry per line, `#` comments) are read by `userList.check` at start and every 5 s by `userFilesLoop` (mtime+size); the entries are merged with the inline lists in `apply` (`mergeEntries`). The only runtime state change besides stats: a changed file re-runs `apply(e.cfg)` under `cfgMu`. A missing/unreadable/oversized file keeps the last good entries and reports `user_files[].error`; a missing file is created once with a comment header (its folder is never created). Limits: 8 MiB, 200000 entries. `GET /ui/api/status` returns `user_files` (path, entries, first 500 `items`, ignored lines, samples, loaded, error).
- **Allowlist host names**: entries that are not IP/CIDR but valid DNS names are resolved by `allowResolveLoop` (startup, on change, every 5 min) into `allowDyn`; `isAllowed` checks static + dynamic sets. A failed lookup keeps the previous addresses. Blocklists and trusted proxies never accept names.
- **Alerts**: `alertLoop` (every 10 min) compares `staleSources` with the already announced set and logs on transitions only; `alert_banner` (default on) controls the UI banner + log line. There is no external notification channel.
- **`block_page_url`**: when set, `blockHandler` answers 302 to it with `ip`, `host`, `reason` (`list`/`manual`) and `time` (RFC 3339 UTC) added to the query. The sniff step stores IP+reason in `pending` keyed by `X-Zoraxy-RequestID` (TTL 30 s, max 10000) because the ingress step only sees Zoraxy as peer. A request already on the target host gets the plugin's own 403 page (no loops).
- **Block page placeholders**: `{{IP}}`, `{{HOST}}`, `{{TIME}}` are replaced (HTML-escaped) in `blockHandler` by `renderBlockPage`. The IP comes from forwarding headers via `forwardedIP` (the ingress peer is Zoraxy itself), `-` if none. The template download is served raw.

### Zoraxy plugin library

The files in `mod/zoraxy_plugin/` are copied verbatim from `github.com/tobychui/zoraxy/src/mod/plugins/zoraxy_plugin`. To update them, replace those files with the latest version from the Zoraxy repo and rebuild.

### Blocklist source

`defaultURL` in `config.go` points to the full list (`prod_data-shield_ipv4_blocklist.txt`) on GitHub raw. Upstream also publishes split lists (`prod_aa-data-shield_ipv4_blocklist.txt` … `prod_ad-…`) and mirrors on GitLab, Codeberg and Bitbucket.
