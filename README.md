# zoraxy-datashield-blocklist

A [Zoraxy](https://zoraxy.aroz.org/) plugin that blocks incoming connections from IPs listed in the [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) — roughly 100,000 known-malicious IPv4 addresses — plus any extra lists you add.

> Fork of [kianby/zoraxy-datashield-blocklist](https://github.com/kianby/zoraxy-datashield-blocklist) with the improvements listed under [What's new in 1.5](#whats-new-in-15).

![Plugin UI screenshot](screenshot.png)

## Features

- Blocks ~100k threat IPs from the Data-Shield list with sub-millisecond overhead per request (lock-free lookups)
- **Lists are cached on disk**: after a restart the plugin protects immediately, even if the network is down
- **Several lists at once** (IPs and CIDR ranges, IPv4 and IPv6); a failing list keeps its last good data
- **Mirror fallback** for the default list (official GitLab, Codeberg and Bitbucket mirrors)
- **Conditional downloads** (`ETag`) and a configurable refresh interval (default every 2 hours, minimum 15 minutes)
- **Allowlist** (IPs/CIDR that are never blocked) and **persistent manual blocklist**
- **Trusted proxies**: real client IP from `CF-Connecting-IP` / `X-Forwarded-For` / `X-Real-IP`, honoured only when the request comes from a proxy you list
- **Custom 403 page**: drop a `block.html` next to the plugin (or point to any `.html` file from the UI, `config.json` or an environment variable); edits apply without a restart
- Live stats: entries loaded, last update per list, total blocked requests (persisted), recent blocks, top blocked IPs
- Private/loopback/link-local/CGNAT addresses are never blocked
- Static binaries (no glibc), so it also loads inside Alpine/musl-based Zoraxy containers

## Requirements

- [Zoraxy](https://zoraxy.aroz.org/) with plugin support enabled
- Go 1.24+ (only to build from source)

## Installation

### From the Zoraxy App Store (recommended)

This fork publishes its own plugin index, so Zoraxy can install and list it like any store plugin:

1. In Zoraxy open **App Store → Settings** (App Store Settings → *Plugin Store Sources*).
2. Add this source URL and click **Add Source**:

   ```text
   https://raw.githubusercontent.com/Carlos-uy/zoraxy-datashield-blocklist/refs/heads/main/index.json
   ```

3. Find **Data-Shield Blocklist** in the App Store and install it, then enable it from the Plugins page.

Zoraxy downloads the binary for its own OS/architecture from the latest GitHub release (linux 386/amd64/arm/arm64/mipsle/riscv64, windows amd64). If you already have the original plugin from the official store installed, remove it first: both use the same plugin ID.

### Pre-built binary

Download the binary for your platform from the [releases page](https://github.com/Carlos-uy/zoraxy-datashield-blocklist/releases), put it in Zoraxy's `plugins/datashield-blocklist/` directory (make it executable) and restart Zoraxy.

### From source

```bash
git clone https://github.com/Carlos-uy/zoraxy-datashield-blocklist.git
cd zoraxy-datashield-blocklist
CGO_ENABLED=0 go build -o datashield-blocklist .
cp datashield-blocklist /path/to/zoraxy/plugins/datashield-blocklist/
```

The plugin will appear in the Plugins section of the Zoraxy admin UI.

## Usage

Once installed and enabled in Zoraxy the plugin works automatically; everything below is optional and managed from the plugin UI. Settings are stored in `config.json` next to the binary.

### Blocklists

Enter one URL per line (plain text, one IP or CIDR per line, `#` comments allowed). Leave the box empty to use the default Data-Shield list. Each list must contain at least *Min. entries per list* valid entries (default 1,000) before it replaces the active data, so an HTML error page or an empty file can never wipe your protection. A failure of one list does not affect the others.

CIDR prefixes broader than /8 (IPv4) or /16 (IPv6) are ignored, so a bad line such as `0.0.0.0/0` cannot block everyone.

### Behind a CDN or another reverse proxy

If Zoraxy does not see the real client IP (it sees your proxy's address instead), add the proxy's addresses under **Trusted proxies**. Requests from those addresses may then carry the client IP in `CF-Connecting-IP`, `X-Forwarded-For` (the first hop that is not itself a trusted proxy is used) or `X-Real-IP`. Requests from any other address cannot spoof these headers. Leave the box empty if clients connect to Zoraxy directly.

### Allowlist and manual blocklist

- **Allowlist**: addresses or CIDR ranges that are never blocked, whatever the lists say (your own IP, monitoring, partners).
- **Manual blocklist**: addresses or CIDR ranges you want blocked in addition to the lists.

Both take effect immediately and survive restarts.

### Custom block page

By default blocked visitors get a small built-in 403 page. To replace it:

- **Simplest**: put a file named `block.html` in the plugin folder (next to the binary). It is used automatically.
- **From the UI**: *Block page* section → enter a path (relative to the plugin folder, or absolute) → Save. The same field is `block_page_file` in `config.json`.
- **From the environment**: `DATASHIELD_BLOCK_PAGE=/path/to/page.html`. The variable is read from Zoraxy's environment (plugins inherit it), e.g. the `environment:` section of a Docker container, so the path must exist where Zoraxy runs. When set it takes priority over the UI/config value.

Precedence: environment variable → `block_page_file` → `block.html` → built-in page.

Notes:

- The file must be a single self-contained `.html`/`.htm` of at most 1 MiB: put CSS inline and embed images as `data:` URIs, because blocked visitors cannot load other files from the plugin.
- Changes to the file are picked up within a few seconds; changing the setting applies immediately.
- If a configured file is missing, empty, too large or unreadable, the built-in page is served (never an empty response) and the problem is shown in the UI and logged once.
- The response status is always `403 Forbidden`. The page is served as-is (no template placeholders).
- The UI can preview the page in use (opened sandboxed) and download the built-in page as a starting template.

### What gets blocked

When a blocked IP connects, Zoraxy routes the request through this plugin's capture handler, which returns a `403 Forbidden` response before the request reaches any proxied backend.

### What is never blocked

- Private ranges `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and IPv6 `fc00::/7`
- Loopback, link-local, unspecified addresses and carrier-grade NAT `100.64.0.0/10`
- Anything on your allowlist

## Files created next to the binary

| File | Purpose |
|------|---------|
| `config.json` (mode 600, may hold the ntfy token) | Settings, allowlist, manual blocklist, trusted proxies |
| `cache/` | Last good copy of every downloaded list |
| `stats.json` | Blocked total, last 100 blocks and top IPs (written at most once a minute, only when something was blocked) |
| `block.html` | Optional custom block page (you create it) |

Example `config.json` (a legacy `blocklist_url` field from older versions is migrated automatically):

```json
{
  "blocklist_urls": [
    "https://raw.githubusercontent.com/duggytuxy/Data-Shield_IPv4_Blocklist/refs/heads/main/prod_data-shield_ipv4_blocklist.txt"
  ],
  "refresh_minutes": 120,
  "min_valid_entries": 1000,
  "trusted_proxies": [],
  "allowlist": [],
  "manual_blocklist": [],
  "block_page_file": ""
}
```

## What's new in 1.6

- Customisable block page (`block.html`, UI field, `DATASHIELD_BLOCK_PAGE`) with live reload, preview and downloadable template

## What's new in 1.5

- On-disk cache of every list; protection starts before the first download finishes
- Several lists, CIDR and IPv6 support, ETag conditional requests, mirror fallback, 32 MiB download cap
- Configurable refresh interval (default 2 h instead of 6 h) and minimum list size
- Allowlist, trusted proxies / real client IP resolution
- Manual blocklist is now persistent
- Recent blocks (last 100) and top blocked IPs in the UI; counter, recent blocks and ranking survive restarts
- Allowlist accepts DDNS host names (for example `home.example.duckdns.org`): they are resolved every 5 minutes, so a changing home IP stays allowed; if DNS fails the last good addresses stay in force
- Stale-list alerts, two independent channels switched on/off in the UI: a warning banner plus a Zoraxy log line, and notifications to a [ntfy](https://docs.ntfy.sh/publish/) topic (optional Bearer token). The title and message of both notifications ("out of date" and "recovered") can be rewritten in the UI with the placeholders `{{LIST}}`, `{{AGE}}` and `{{ERROR}}` (an "Insert variable" menu under each field adds them at the cursor); they are stored in `config.json`. "Send test messages" sends both using the real data of your first list (URL, age, last error), with `[TEST]` in front of each title. A list is stale after 24 h (or 3 refresh intervals) without a successful update, or if it never loaded
- "Check an IP" tool in the UI: shows whether an address is private, allowlisted, in the manual list or in which list
- Block page placeholders `{{IP}}`, `{{HOST}}` and `{{TIME}}` (HTML-escaped; the preview shows sample values)
- State-changing API calls are POST-only (`/ui/api/add-ip`, `remove-ip`, `allow-add`, `allow-remove`, `settings`, `refresh`); `/ui/api/set-url` is replaced by `/ui/api/settings`
- Static (`CGO_ENABLED=0`) release binaries; CI runs `go vet` and `go test -race`

## Releasing a new version

1. Bump `VersionMajor/Minor/Patch` in `pluginSpec` (`main.go`).
2. Run `go test -run TestStoreFiles -update-store .` to regenerate `.introspect` and `index.json`; commit.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`. The release workflow checks that the tag equals the plugin version, builds the static binaries and publishes them; the App Store source (`index.json`, which points at `releases/latest`) then serves the new version.

`go test` fails if `.introspect` or `index.json` drift from the version in the code.

## Blocklist source

The default list is the full [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) maintained by [@duggytuxy](https://github.com/duggytuxy) (GPL-3.0). It targets scanners, botnets and other high-confidence threat sources.

## License

See [LICENSE](LICENSE).
