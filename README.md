# Data-Shield Blocklist for Zoraxy

> **Thank you to the original creator, kianby!** This plugin grew from your work: you brought the Data-Shield blocklist to Zoraxy and shared it with everyone. Original repository:
> <https://github.com/kianby/zoraxy-datashield-blocklist>
> Without that foundation, none of the improvements below would exist. 🙏

A [Zoraxy](https://zoraxy.aroz.org/) plugin that blocks incoming connections from IPs listed in the [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) — roughly 100,000 known-malicious IPv4 addresses — plus any extra lists you add. It works on its own, with no account and no external service besides the lists themselves.

![Data-Shield Blocklist in dark mode](docs/overview-dark.png)

## Highlights

**Protection that keeps working**

- **Lists cached on disk**: after a restart the plugin protects immediately, even if the network is down.
- **Several lists at once** (IPs and CIDR ranges, IPv4 and IPv6). A failing list keeps its last good data and never affects the others; a download must contain a minimum number of valid entries before it replaces the active data, so an HTML error page can never wipe your protection.
- **Mirror fallback** for the default list (official GitLab, Codeberg and Bitbucket mirrors), conditional downloads (`ETag`) and a configurable refresh interval.
- Lock-free lookups: sub-millisecond overhead per request.

**Fewer false alarms, real client IPs**

- **Allowlist** of IPs, CIDR ranges and **DDNS host names** (resolved every 5 minutes, so a changing home IP stays allowed). The allowlist always wins over every list.
- **Trusted proxies**: the real client IP is read from `CF-Connecting-IP`, `X-Forwarded-For` or `X-Real-IP` only when the request comes from a proxy you list, so visitors cannot spoof it.
- Private, loopback, link-local and CGNAT addresses are never blocked.
- **Persistent manual blocklist** for your own IPs and ranges, optionally in a plain text file (`manual_blocklist_file`, same for the allowlist) that is reloaded automatically when you edit it.

**Know what is happening**

- Live stats that survive restarts: entries loaded, last update per list, total blocked requests, the last 100 blocks and the most blocked IPs.
- **Check an IP**: tells you whether an address is private, allowlisted, in your manual list or in which list, and whether it would be blocked.
- **Stale-list alerts**: a banner in the UI plus a log line.

**Your own block page**

- Custom 403 page (`block.html`, `block_page_file` in the configuration, or an environment variable) with `{{IP}}`, `{{HOST}}` and `{{TIME}}` placeholders, live reload and a preview in the UI.
- Or redirect blocked visitors to a page you host (`block_page_url`, for example PHP) that receives the IP, host, reason and time.

**One configuration file**

- Everything is configured in a commented `config.yaml`; the plugin page shows the active configuration (read-only) together with any problem found in the file. A complete guide in Spanish is in [`docs/GUIA.md`](docs/GUIA.md).

**Modern interface**

- Theme-aware design that follows Zoraxy's light and dark modes, and a layout that adapts to phones: tables slide sideways instead of squeezing the text.
- Static binaries (no glibc), so the plugin also loads inside Alpine/musl-based Zoraxy containers.

## Screenshots

| Allowlist and manual blocklist | Check an IP |
| --- | --- |
| ![Allowlist and manual blocklist](docs/panel-lists.png) | ![Check an IP](docs/panel-check.png) |

![Configuration (read-only)](docs/panel-config.png)

![Blocklists](docs/panel-blocklists.png)

![Recent blocks and top blocked IPs](docs/panel-recent.png)

![Alerts](docs/panel-alerts.png)

![Block page](docs/panel-blockpage.png)

| Light mode | On a phone |
| --- | --- |
| ![Light mode](docs/overview-light.png) | ![Phone layout](docs/mobile-dark.png) |

## How it works

The plugin uses Zoraxy's **Dynamic Capture** mode. Zoraxy asks the plugin about every request (`/sniff`); the plugin resolves the client IP, skips private and allowlisted addresses, looks the IP up in the manual list and in every blocklist (an in-memory lookup), and answers *block* or *let it through*. For blocked requests Zoraxy sends the visitor to the plugin's block handler, which returns the `403 Forbidden` page before the request reaches any of your services.

On startup the plugin loads its configuration and the cached lists from disk (no network), so protection starts at once; a background task then downloads the lists and repeats it every refresh interval.

## Requirements

- [Zoraxy](https://zoraxy.aroz.org/) with plugin support enabled
- Go 1.24+ (only to build from source)

## Installation

### From the Zoraxy App Store (recommended)

This repository publishes its own plugin index, so Zoraxy can install and list it like any store plugin:

1. In Zoraxy open **App Store → Settings** (App Store Settings → *Plugin Store Sources*).
2. Add this source URL and click **Add Source**:

   ```text
   https://raw.githubusercontent.com/Carlos-uy/zoraxy-datashield-blocklist/refs/heads/main/index.json
   ```

3. Find **Data-Shield Blocklist** in the App Store and install it, then enable it from the Plugins page.

Zoraxy downloads the binary for its own OS/architecture from the latest GitHub release (linux 386/amd64/arm/arm64/mipsle/riscv64, windows amd64). If you already have another build of this plugin installed, remove it first: they share the same plugin ID.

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

A complete guide in Spanish covering every option and feature is in [`docs/GUIA.md`](docs/GUIA.md).

Once installed and enabled in Zoraxy the plugin works automatically; everything below is optional. The plugin is configured in **`config.yaml`** next to the binary; the plugin UI shows the active configuration (read-only) together with the status, the lists, recent blocks and the *Check an IP* tool. After editing `config.yaml`, restart the plugin (disable and enable it in Zoraxy) to apply the changes.

The file is created with every option and a comment on the first start. If you upgrade from a version that used `config.json`, its settings are copied once into `config.yaml` (the old file is left untouched and is no longer used). If `config.yaml` has a syntax error or an unknown key, the plugin starts with the default configuration, never overwrites your file, and shows the problem in the UI and in the log; invalid individual entries (a bad URL, a too broad CIDR…) are ignored and listed the same way.

### Blocklists

Set `blocklist_urls` to a list of URLs (plain text, one IP or CIDR per line, `#` comments allowed). Leave it empty to use the default Data-Shield list. Each list must contain at least `min_valid_entries` valid entries (default 1,000) before it replaces the active data, so an HTML error page or an empty file can never wipe your protection. A failure of one list does not affect the others.

CIDR prefixes broader than /8 (IPv4) or /16 (IPv6) are ignored, so a bad line such as `0.0.0.0/0` cannot block everyone.

### Behind a CDN or another reverse proxy

If Zoraxy does not see the real client IP (it sees your proxy's address instead), add the proxy's addresses to `trusted_proxies`. Requests from those addresses may then carry the client IP in `CF-Connecting-IP`, `X-Forwarded-For` (the first hop that is not itself a trusted proxy is used) or `X-Real-IP`. Requests from any other address cannot spoof these headers. Leave it empty if clients connect to Zoraxy directly.

### Allowlist and manual blocklist

- **`allowlist`**: addresses or CIDR ranges that are never blocked, whatever the lists say (your own IP, monitoring, partners). It also accepts host names (for example a DDNS name), resolved every 5 minutes.
- **`manual_blocklist`**: addresses or CIDR ranges you want blocked in addition to the lists.

For long lists, keep them in their own text files instead of `config.yaml`:

```yaml
manual_blocklist_file: "manual_blocklist.txt"
allowlist_file: "allowlist.txt"
```

Each file has one entry per line (IP or CIDR; the allowlist file also accepts host names) and `#` starts a comment. Paths are relative to the plugin folder or absolute. The entries are **added** to the inline lists, so both can be used together. The files are reloaded within a few seconds when they change, with no restart, and backing a list up is just copying the file. If a configured file does not exist yet it is created with a short comment (its folder must exist). If a file later disappears or cannot be read, the last good entries stay active and the problem is shown in the UI. Examples: [`examples/manual_blocklist.txt`](examples/manual_blocklist.txt) and [`examples/allowlist.txt`](examples/allowlist.txt).

### Custom block page

By default blocked visitors get a small built-in 403 page. To replace it:

- **Simplest**: put a file named `block.html` in the plugin folder (next to the binary). It is used automatically.
- **From the configuration**: `block_page_file` in `config.yaml`, a path relative to the plugin folder or absolute.
- **From the environment**: `DATASHIELD_BLOCK_PAGE=/path/to/page.html`. The variable is read from Zoraxy's environment (plugins inherit it), e.g. the `environment:` section of a Docker container, so the path must exist where Zoraxy runs. When set it takes priority over the config value.

Precedence: environment variable → `block_page_file` → `block.html` → built-in page.

Notes:

- The file must be a single self-contained `.html`/`.htm` of at most 1 MiB: put CSS inline and embed images as `data:` URIs, because blocked visitors cannot load other files from the plugin.
- Changes to the file are picked up within a few seconds.
- If a configured file is missing, empty, too large or unreadable, the built-in page is served (never an empty response) and the problem is shown in the UI and logged once.
- The response status is always `403 Forbidden`. The placeholders `{{IP}}`, `{{HOST}}` and `{{TIME}}` are replaced (HTML-escaped) with the blocked visitor's data; `{{IP}}` comes from the forwarding headers sent by Zoraxy and shows `-` when there is none. The preview in the UI uses sample values.
- The UI can preview the page in use (opened sandboxed) and download the built-in page as a starting template.

#### Redirect to an external block page (`block_page_url`)

Instead of serving the page itself, the plugin can send blocked visitors (HTTP 302) to a page you host elsewhere, for example a PHP page, by setting `block_page_url` in `config.yaml`:

```yaml
block_page_url: "https://blocked.example.com/datashield_locked/"
```

The plugin appends these query parameters to the URL (parameters already in your URL are kept):

| Parameter | Content |
|-----------|---------|
| `ip` | blocked client IP |
| `host` | host the visitor tried to reach |
| `reason` | `list` (a downloaded list) or `manual` (your manual blocklist) |
| `time` | moment of the block, RFC 3339 in UTC |

These values travel in the URL, so the visitor can edit them: the page must treat them as untrusted text (validate and HTML-escape them) and, if it needs a reliable IP, take it from the request itself. The URL must be absolute `http`/`https`, without credentials or fragment, up to 2048 characters. If the visitor is already on that same host the plugin serves its own page instead, so a protected site can never redirect to itself in a loop. Leave `block_page_url` empty to keep serving the page from the plugin.

[`examples/datashield_locked/index.php`](examples/datashield_locked/index.php) is a PHP version of the example page below that reads those parameters safely, takes the IP from the request, shows a short reference code and keeps a rotating JSON log (directory set by the `DATOS_DIR` environment variable).

#### Example block page

[`examples/block.html`](examples/block.html) is a ready-to-use page: an interactive particle background that reacts to mouse and touch, a shield whose keyhole is opened by a key (animated in a loop), a message explaining that the block lasts while the address stays on the list and can be permanent, and the request details (`{{IP}}`, `{{HOST}}`, `{{TIME}}`). It is a single self-contained file of about 14 KB with no external requests, and the shield is drawn in the page itself (no logo files). Copy it next to the binary as `block.html`, or point `block_page_file` to it.

![Example block page](docs/blockpage-example.png)

### Alerts

A list is considered **out of date** when it has not been updated successfully for 24 hours (or three refresh intervals, if longer) or it never loaded. The plugin tells you only when the state changes (out of date, and again when it recovers) with a warning banner in the plugin page and a line in the Zoraxy log. Set `alert_banner: false` in `config.yaml` to switch both off.

### Check an IP

Type an address and the plugin tells you, without blocking anything, whether it is private, allowlisted, in the manual list or in which list, and whether it would be blocked.

### What gets blocked

When a blocked IP connects, Zoraxy routes the request through this plugin's capture handler, which returns a `403 Forbidden` response before the request reaches any proxied backend.

### What is never blocked

- Private ranges `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16` and IPv6 `fc00::/7`
- Loopback, link-local, unspecified addresses and carrier-grade NAT `100.64.0.0/10`
- Anything on your allowlist

## Files created next to the binary

| File | Purpose |
|------|---------|
| `config.yaml` (mode 600) | All settings: lists, allowlist, manual blocklist, trusted proxies, block page, alerts |
| `cache/` | Last good copy of every downloaded list |
| `stats.json` | Blocked total, last 100 blocks and top IPs (written at most once a minute, only when something was blocked) |
| `block.html` | Optional custom block page (you create it) |
| `manual_blocklist.txt`, `allowlist.txt` (any name/path) | Optional list files named by `manual_blocklist_file` / `allowlist_file` |

Example `config.yaml` (every key is optional; the file the plugin creates documents all of them):

```yaml
blocklist_urls: []          # empty = default Data-Shield list
refresh_minutes: 120
min_valid_entries: 1000
trusted_proxies: []
allowlist:
  - "203.0.113.7"
  - "home.example.com"
allowlist_file: ""          # e.g. "allowlist.txt"
manual_blocklist: []
manual_blocklist_file: ""   # e.g. "manual_blocklist.txt"
block_page_file: ""
block_page_url: ""          # e.g. "https://blocked.example.com/datashield_locked/"
alert_banner: true
```

## Version history

### 1.12

- The UI lists the entries of the list files together with those of `config.yaml` (first 500 per file).
- `manual_blocklist_file` and `allowlist_file`: keep long lists in plain text files (one entry per line, `#` comments), reloaded automatically when they change. The UI shows each file's entry count, ignored lines and errors.
- Full guide in Spanish: [`docs/GUIA.md`](docs/GUIA.md).

### 1.11

- ntfy notifications and the editable alert texts were removed; the stale-list banner and log line remain. Old `ntfy_*`/`alert_*`/`recover_*` keys in `config.json` are ignored during migration.
- Configuration moved to `config.yaml` (commented, created on first start; `config.json` is migrated once). The UI now shows the configuration read-only, together with any problem found in the file; the write endpoints of the API were removed.
- `block_page_url`: redirect blocked visitors to an external page (for example PHP) with `ip`, `host`, `reason` and `time`. Example PHP page included.

### 1.9.x

- Modern interface (theme-aware cards and panels, header with status) and a phone-friendly layout: the tables keep a readable width and scroll sideways instead of squeezing the text; buttons and fields wrap with proper spacing.

### 1.8

- DDNS host names in the allowlist and stale-list alerts (banner and log line).

### 1.7

- The last 100 blocks and the top blocked IPs are persisted; the recent blocks box scrolls with a sticky header.
- *Check an IP* tool and block page placeholders `{{IP}}`, `{{HOST}}`, `{{TIME}}`.

### 1.6

- Customizable block page (`block.html`, UI field, `DATASHIELD_BLOCK_PAGE`) with live reload, preview and downloadable template.

### 1.5

- On-disk cache of every list: protection starts before the first download finishes.
- Several lists, CIDR and IPv6 support, ETag conditional requests, mirror fallback and a 32 MiB download cap.
- Configurable refresh interval (default 2 h instead of 6 h) and minimum list size.
- Allowlist, trusted proxies and real client IP resolution; the manual blocklist is now persistent.
- State-changing API calls are POST-only.
- Static (`CGO_ENABLED=0`) release binaries; CI runs `go vet` and `go test -race`.

## Releasing a new version

1. Bump `VersionMajor/Minor/Patch` in `pluginSpec` (`main.go`).
2. Run `go test -run TestStoreFiles -update-store .` to regenerate `.introspect` and `index.json`; commit.
3. Tag and push: `git tag vX.Y.Z && git push origin vX.Y.Z`. The release workflow checks that the tag equals the plugin version, builds the static binaries and publishes them; the App Store source (`index.json`, which points at `releases/latest`) then serves the new version.

`go test` fails if `.introspect` or `index.json` drift from the version in the code.

## Blocklist source

The default list is the full [Data-Shield IPv4 Blocklist](https://github.com/duggytuxy/Data-Shield_IPv4_Blocklist) maintained by [@duggytuxy](https://github.com/duggytuxy) (GPL-3.0). It targets scanners, botnets and other high-confidence threat sources.

## License

See [LICENSE](LICENSE).
