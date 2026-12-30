<p align="center"><img src="assets/logo.png" alt="Bidara logo" width="120"></p>

# Bidara

**Bidara** is a Rust replacement for a legacy **Cacti 0.8.8h** network
monitoring installation: the same console menus and workflow, but **no
RRD**. Metrics live in **PostgreSQL + TimescaleDB**, graphs are rendered
with vendored [uPlot](https://github.com/leeoniya/uPlot), and the poller,
dashboard, importer, router-backup engine, Telegram bot, and capacity
reporting are all native Rust.

> Ringkasan: Bidara adalah pengganti Cacti 0.8.8h dalam Rust — menu
> sama, tanpa RRD, PostgreSQL + TimescaleDB, poller nyata 60 detik,
> graph modern, RBAC/ACL, backup router, bot Telegram, dan report
> kapasitas upstream otomatis. Bahasa default UI: English.

![Bidara graph — demo data](docs/demo-graph.png)

*Demo graph with generated data (download green, upload blue, legend
below the plot). Real deployments render live poller data the same way.*

## Features

### Poller
- 60-second cycles aligned to the minute, high async concurrency
  (a full ~11,000-item cycle finishes in ~15 s on modest hardware).
- Native SNMP v1/v2c client (GET batching, GETNEXT, GETBULK),
  500 ms timeout / 3 retries by default, COUNTER wrap handling
  (32/64-bit), GAUGE / DERIVE / ABSOLUTE rates.
- Native Rust equivalents of common Cacti script inputs:
  `ss_fping` (Advanced Ping), `ss_host_cpu`, `ss_host_disk`,
  MikroTik temperature, SNMP walk count, Linux memory, load average.
  Unsupported legacy script items are marked and counted in the UI,
  never silently skipped. No PHP is executed.
- **Advanced Ping**: min/avg/max/loss/dev per device, enable per
  device or in bulk from the Devices page.

### Graphs
- Modern gradient area charts: **download green, upload blue**
  (gradients within those hues), vertical fade fill, peak pill badge,
  current-value dot, legend **below** the plot with
  current / average / peak.
- Ranges 1h / 6h / 24h / 7d / 30d / 1y served from raw samples and
  TimescaleDB continuous aggregates (5m / 1h / 1d), legacy graph
  formulas evaluated per point (e.g. bytes → bits). RRD-only Cacti
  menus (CDEFs, Colors, GPRINT Presets, RRAs) are removed — retention
  lives under **Retention & Aggregates**.
- Crosshair tooltip, drag-to-zoom, double-click reset, realtime view
  with 10 s refresh, native "errorimage" placeholder for empty ranges.
- **Export PNG** for reports: server-side 1200×560 render with title,
  legend, range, and export timestamp (WIB), login + ACL enforced.
- **Graph Trees fully customizable** (like Cacti): create, rename,
  duplicate and delete trees; add/remove nested **Header / Host /
  Graph** items, reorder them, move items to another parent, and
  choose Manual / Alphabetic / Natural sort. The graphs tab reflects
  changes immediately; deleting a tree or item never deletes the
  graph or device itself. Client users only see trees in their ACL.

### Monitor & Topology
- Monitor tab: host cards with live ping current/average/loss,
  Normal / Recovering / Down states, auto-refresh.
- Topology tab: native SVG from one canonical node/link JSON on the
  server (`topology.json` in the data directory; see
  `assets/topology.example.json`), styled like the Topologi Router
  Turbo Space — plain circles sized by link degree with the degree
  number inside, **router name + IP below each node**, curved links
  in a unique colour per link with a numbered pill, light/dark grid
  canvas and a legend strip. Category fills: special node orange,
  Jakarta red, hub teal, router cyan, leaf slate; unverified nodes
  get a dashed ring. Live status from Monitor: a **pulsing red halo
  + DOWN badge** marks down nodes (fill stays the category colour),
  recovering pulses amber; click a node to open its graphs.
- **Monitoring Alarm Sound** (Settings → Alarm Sound): per-user
  choice of WebAudio-generated sounds (Classic Beep, Siren, Chime,
  Bell, Digital Alert, Off) with separate down/recovery sounds,
  volume, Test buttons, enable/mute, and play-once or repeat-every-N
  -seconds while down. Applies on Monitor and Topology; browsers
  require a click on Enable Sound before audio can play. Changing it
  needs the `settings.edit` permission.
- **Interactive topology**: drag routers to rearrange (positions
  auto-save to the database and are written back to the canonical
  JSON; Reset layout restores it), wheel/pinch zoom, pan, fit and a
  minimap. **Clicking a link opens a pop-up with the facing-interface
  traffic graphs** — side A's interface toward B and side B's toward
  A — auto-suggested from graph titles with a confidence score, and
  assignable per link end by Admin/Support (`topology.edit`); clients
  view only their ACL devices. **Hovering a link** shows a traffic
  preview pop-up with **one main 1-hour traffic graph of the selected
  interface** (download green / upload blue, legend below; A/B toggle
  switches the displayed side without opening the full pop-up, an
  unmapped link shows its top candidate labelled *suggested, click to
  assign*) plus current in/out for both facing interfaces; on touch
  devices the first tap previews, the second opens the full pop-up.
- **Topology editor** (✎ Edit topology, `topology.edit`): add, edit
  and delete routers and links as the network changes, with
  searchable router/link lists and forms. Routers are picked from
  **registered Devices first** (search hostname/IP with live
  up/down status; hostname + IP fill in automatically and the node
  stays linked to the device for Monitor status) — manual entry is
  the fallback and can optionally register the router as a Device.
  The link form lists each router's **SNMP interfaces** (live
  ifTable/ifXTable walk with the stored community, cached 5 minutes
  with a Refresh button, merged with polled traffic graphs and
  current rates; unreachable SNMP falls back to poller data with a
  note). Picking the facing interfaces stores them on the link and
  automatically sets its traffic-graph mapping for hover/click.
  Duplicate and self links are rejected, deletes warn about removed
  links/mappings, and every change is audit-logged and written back
  to the canonical JSON.
- Sidebar menu has an explicit **☰ Hide menu / Show menu** button in
  the header on every page (state persists; content widens).

### User management, RBAC & ACL
- Argon2id passwords, hashed session tokens, audit log.
- Roles **Admin / Support (NOC) / Client** with a per-menu permission
  matrix plus per-role and per-user overrides, default deny,
  enforcement on every page and API (not just hidden menus).
- **Clients see only their own traffic**: per-device / graph-tree ACL
  filters devices, graphs, monitor, reports, exports, and the
  Telegram bot. Support users see only the console menus granted.

### Router Backup
- Native feature (replaces the old *routerconfigs* plugin, modelled on
  a MikroTik backup panel): MikroTik `.rsc` export, BSDRP directory
  (`etc/rc.conf`, `bird.conf`, `cfg/*`, checkpoints), Linux/FreeBSD
  section files — via SSH, credentials encrypted at rest.
- **Add/Edit Device form includes a Backup section** (enable checkbox,
  device type, SSH/API method, port, user, password/key, schedule,
  retention). Router Backups menu: list, run now, view, download,
  diff between backups. Default schedule 08:00 & 18:00 WIB,
  daily/weekly/monthly retention. Restore is not part of v1, and the
  MikroTik API method is not implemented yet (SSH works).

### Telegram bot
- Dedicated Bidara bot (create it via BotFather; enter the token in
  **Settings → Telegram**, never in chat). Inline menu mirrors the
  Bidara menus: Monitor, Devices, Graphs, Topology, Router Backups,
  Data Sources, Templates, System Status, Help.
- Update destinations are configurable per row: **group chat ID,
  private chat ID, or both**, with per-destination alert types and a
  test button. Command allowlist is separate from alert destinations.
- Alerts: device down/recovered (anti-flap), backup success/failure,
  poller problems, daily summary. Client scope follows the linked
  Bidara user.

### Reports & Capacity Watchlist
- **Reports menu** (Utilities): pick graphs — especially **upstream**
  links — checklist/tag them (default tag `Upstream`), and set the
  **purchased capacity** (Mbps/Gbps), threshold (default **80%**),
  direction (Inbound / Outbound / max), evaluation window
  (peak 15 min / average 1 h / sustained 15 min), reminder cooldown,
  Telegram destinations, and a free-text **report reason** for
  management. Capacity found in a graph title (e.g. `xe2.112 500M`,
  `xe2.113 1,5G`) is offered as a form suggestion only — nothing is
  activated until you tick and save.
- The same checklist form appears on graph detail and thumbnails.
- An evaluator runs every 5 minutes: crossing the threshold
  auto-generates a report (Warning ≥ threshold, Critical ≥ 95%),
  reminders follow the cooldown, recovery is reported when usage
  falls back. Reports contain a utilization table (capacity,
  current/average/peak, %, status), the reason, WIB timestamp, and
  PNG graph attachments; download as standalone HTML or **send to
  management via Telegram** (text summary + photo per graph).
  History keeps trigger, send status, and destinations — if the bot
  token is not set yet the status honestly reads `bot_inactive`.

### Native plugin features & plugin base
- Former Cacti plugins implemented natively include aggregate graphs,
  errorimage, monitor, realtime, routerconfigs (Router Backup),
  settings, superlinks (Topology), usertrack (audit log), rrdclean
  (Data Cleanup dry-run), Advanced Ping, and Telegram.
- A plugin base (manifest / registry / hooks in `bidara-core`) exists
  for future plugins (e.g. Weathermap-style maps) built on top.

### Cacti importer
- Idempotent metadata import from a legacy Cacti MariaDB/MySQL
  database: devices, data sources, series, graphs/items, templates,
  trees, data queries/inputs, poller items, users, settings,
  aggregate templates. Legacy IDs are preserved.
- Old MD5 password hashes are **not** imported; imported users are
  must-reset. RRD history is not imported (see Roadmap).

## Architecture

```
devices ──SNMP/script──▶ bidara-poller ──▶ metric_samples (hypertable)
                                              │ continuous aggregates
                                              ▼ 5m / 1h / 1d
browser ◀── bidara-frontend (nginx) ◀── bidara-server (Axum backend)
              │  static assets + login    ├─ dashboard / graphs / monitor
              │  page, proxy /api/*       ├─ router backup scheduler
              └─ single LAN entry point   ├─ Telegram bot + alerts
                                          └─ capacity evaluator + reports
                                  ◀── PostgreSQL + TimescaleDB
bidara-import ──▶ metadata (one-shot, from legacy Cacti DB)
```

Cargo workspace:

| Crate | Role |
|---|---|
| `bidara-core` | Domain model, rate/wrap math, menu parity, plugin base |
| `bidara-db` | SQL migrations (applied automatically at startup) |
| `bidara-server` | Axum backend: dashboard pages, graph API, export PNG, auth/RBAC, backup, Telegram, reports |
| `frontend/` | Separate nginx service: static assets + login page, reverse proxy to backend |

**Frontend stack: no React, no Node, no build step.** Pages are
server-rendered HTML from Rust (Axum) with vanilla JS and a vendored
[uPlot](https://github.com/leeoniya/uPlot) 1.6.32 for graphs; CSS is
hand-written, fonts are system fonts, and every asset is self-hosted
(no CDN). Frontend and backend are separate services: if the frontend
is down, backend + poller keep collecting; if the backend is down,
the frontend still serves the login page with a clear error, and the
poller keeps running. The backend port is not reachable from the LAN
— the frontend is the only entry point. Authenticated pages are still
server-rendered by the backend and proxied; static assets and the
login page are served directly by the frontend.
| `bidara-poller` | 60 s poller (SNMP + native script inputs) |
| `bidara-import` | One-shot legacy Cacti metadata importer |

Performance notes: Monitor/Topology/Devices use batch CTE queries
(not per-device correlated subqueries), the Console sample total is a
planner-statistics estimate (`~`, not a full `count(*)` over the
hypertable), continuous aggregates are real-time
(`materialized_only=false`) so 24 h/7 d graphs include the latest
minutes, and the frontend nginx serves gzip + 1 h asset caching.
Measured on the reference deployment (368 devices, ~25M samples):
Monitor/Topology ~5.5 s → ~0.1 s, Devices ~3.3 s → ~0.06 s,
Console ~0.5 s → ~0.09 s.

Rough sizing: ~16M samples/day at ~11k poller items; raw samples with
Timescale compression are estimated at 15–40 GB for 90 days. Start
with 4 vCPU / 8 GB RAM / 200 GB SSD and adjust retention. All
timestamps use **Asia/Jakarta (WIB)**.

## Requirements

- Docker + Compose plugin, **or** PostgreSQL 16 with the TimescaleDB
  extension and a Rust toolchain for the native install.
- Network reachability from the poller host to monitored devices
  (SNMP UDP 161, ICMP for Advanced Ping, SSH for router backups).

## Installation — Docker Compose (recommended)

```bash
git clone https://github.com/ashadebi/bidara.git
cd bidara
cp .env.example .env
chmod 600 .env
# Edit .env:
#   BIDARA_DB_PASSWORD   strong database password
#   BIDARA_BIND_IP       LAN IP to bind the dashboard (default 127.0.0.1)
#   BIDARA_SECRET_KEY    openssl rand -hex 32
docker compose up -d --build
docker compose --profile poller up -d   # start the poller
```

- Dashboard: `http://<BIDARA_BIND_IP>:8383/` (bind LAN only, not public).
- Services: `frontend` (nginx, dashboard entry point on 8383),
  `server` (Axum backend, internal compose network only, no host
  port), `db` (TimescaleDB pg16, volume `bidara-db`, host port
  `127.0.0.1:5432`), `poller` (profile `poller`), `import`
  (profile `import`, one-shot).
- Server data (bootstrap token, router backups, `topology.json`)
  lives in the `bidara-data` volume at `/var/lib/bidara`.
- Migrations run automatically when the server/importer starts.
- Update: `docker compose up -d --build`.
  Backup DB: `docker compose exec db pg_dump -U bidara bidara > bidara.sql`.

### First run

1. Open `/login`. The initial-setup form asks for the **bootstrap
   token** from `bootstrap-token.txt` in the server data directory
   (mode 600; in the container volume) and an admin username/password
   (≥ 10 characters). On a fresh install this creates the admin; after
   a Cacti import, type the imported admin username to activate it.
   The form disables itself once an admin has a password.
2. Create Support/Client users and ACLs in **User Management**.
3. Optional Telegram: create a bot with **@BotFather** (`/newbot`),
   then enter the token, destinations (group / private / both), and
   allowlist in **Settings → Telegram** and send a test message.

## Installation — Native (systemd)

Prerequisites: PostgreSQL 16 + TimescaleDB
(`shared_preload_libraries='timescaledb'`, restart PostgreSQL),
database and user `bidara`, host timezone Asia/Jakarta
(`timedatectl set-timezone Asia/Jakarta`), Rust toolchain.

```bash
cargo build --release
sudo bash deploy/native/install.sh
sudoedit /etc/bidara/bidara.env   # DATABASE_URL, BIDARA_LISTEN, BIDARA_SECRET_KEY
sudo systemctl restart bidara-server
sudo systemctl enable --now bidara-poller
```

Binaries land in `/usr/local/bin/bidara-*`, units in
`deploy/native/bidara-{server,poller}.service`, env in
`/etc/bidara/bidara.env` (640 root:bidara), data in `/var/lib/bidara`.
The frontend is a separate nginx service: static files in
`/usr/share/bidara-frontend`, config
`/etc/nginx/conf.d/bidara.conf` (listens 8383, proxies to the backend
on `127.0.0.1:8180`); install nginx first, or copy the config
manually. First-run setup is the same bootstrap-token flow as above.

## Migrating from Cacti 0.8.8h

1. Point `CACTI_DATABASE_URL` at the legacy Cacti MariaDB (read-only
   user recommended) and run the importer once:
   `docker compose --profile import run --rm import`
   (native: `set -a; . /etc/bidara/bidara.env; bidara-import`).
   Remove `CACTI_DATABASE_URL` from the env afterwards.
2. Run Bidara's poller **beside** the old Cacti (dual-poll) and compare
   graphs before cutover. Make sure both hosts run NTP — a clock skew
   of a couple of minutes makes traffic comparisons look wrong.
3. Imported users must reset passwords (MD5 not imported); set initial
   passwords and roles/ACLs in User Management.
4. RRD history files are not imported; Bidara starts collecting fresh
   samples (importing RRD history into aggregates is on the roadmap).

## Configuration

`bidara.example.toml` documents the file-based example; the running
services are configured by environment variables:

| Variable | Used by | Meaning |
|---|---|---|
| `DATABASE_URL` | server/poller/import | PostgreSQL connection string |
| `CACTI_DATABASE_URL` | import | Legacy Cacti MariaDB (one-shot, then remove) |
| `BIDARA_LISTEN` | server | Backend listen address, e.g. `127.0.0.1:8180` native (frontend proxies to it) |
| `BIDARA_BIND_IP` / `BIDARA_PORT` | compose | Dashboard bind IP / host port (8383) |
| `BIDARA_DB_PASSWORD` / `BIDARA_DB_PORT` | compose | Database password / host port (5432, loopback) |
| `BIDARA_SECRET_KEY` | server | At-rest encryption key for backup credentials + Telegram token (`openssl rand -hex 32`) |
| `BIDARA_DATA_DIR` | server | Bootstrap token, `topology.json` (default `/var/lib/bidara`) |
| `BIDARA_BACKUP_DIR` | server | Router backup files |
| `BIDARA_TOPOLOGY_FILE` | server | Explicit topology JSON path (overrides data dir) |
| `BIDARA_POLL_DEVICE_LIMIT` | poller | 0 = all devices; >0 = ramp subset |
| `BIDARA_POLL_CONCURRENCY` | poller | Async concurrency (default 256) |
| `BIDARA_POLL_PER_DEVICE` | poller | Per-device parallelism (default 4) |
| `BIDARA_SNMP_TIMEOUT_MS` / `BIDARA_SNMP_RETRIES` | poller | SNMP timeout (500) / retries (3) |
| `BIDARA_COOKIE_SECURE` | server | Set when serving behind HTTPS |

## Usage

- **Add a device**: Devices → Add (or import). The form mirrors the
  old Cacti host form — description/hostname, host template, SNMP
  version/community (stored encrypted, never shown again)/port/
  timeout/retries/max OID, SNMPv3 fields (stored encrypted; poller
  is v1/v2c only for now), ping method/port/timeout/retries,
  availability method, notes, disabled, Advanced Ping — with
  **Test SNMP** (sysName/sysDescr/uptime) and **Test Ping** buttons.
  Devices support full CRUD: edit, duplicate (disabled copy),
  disable/enable, delete with impact confirmation, and bulk
  disable/enable/delete. The **Create Graphs** button at the bottom of
  the Add/Edit Device form is disabled until the device is saved
  ("Save the device first") and becomes active right after saving;
  it discovers
  the host's real OIDs (interfaces with traffic + errors/discards,
  CPU, RAM/storage, load, processes/users, uptime, temperature)
  and creates the selected data sources/series/poller items/graphs
  idempotently; unsupported items are marked, not invented.
  Fill the Backup section
  there if the router should be backed up on schedule.
- **Enable Advanced Ping**: Devices list → Enable button per device or
  the bulk action; ping appears in Monitor and as a graph.
- **Watch upstream capacity**: open the upstream graph, tick
  *Capacity watch / Upstream*, set purchased capacity + threshold
  (80%), reason, and Telegram destinations — or multi-select graphs in
  **Reports → Add Graphs to Watchlist**. Generate a report manually
  any time, or let the evaluator auto-generate at the threshold.
- **Export a graph PNG**: Export PNG button on any graph card/detail.
- **Customize graph trees**: Console → Graph Trees → Add Tree, then
  *Edit Items* to add headers, hosts and graphs, reorder with ↑/↓,
  or move items to another parent; the graphs tab updates at once.
- **Client/support access**: User Management → role + permission
  matrix; assign devices/trees to clients so they only see their own
  traffic.
- **Monitor a Cegatan DNS host** (host template **Cegatan DNS**):
  add the device with that template, set **Metrics URL** to the
  Cegatan dashboard Prometheus endpoint
  (`http://<dns-host>:8080/metrics`; empty = that default from the
  hostname) and the optional metrics Bearer token (stored
  encrypted). The Cegatan host must allow the Bidara host in its
  `[metrics]` allowlist, or use the token. **Test Cegatan Metrics**
  scrapes twice and shows live QPS before saving. Create Graphs
  then offers, QPS first and pre-checked: DNS QPS
  (queries/allowed/drops/SERVFAIL per second), cache
  hits/misses/recursed, health (dnsdist/Unbound/BIRD up, BGP, RTBH
  routes, CDB entries, sync age) and host load/RAM/disk from
  `/metrics`, plus the usual SNMP CPU/RAM/storage/interface items
  when SNMP is enabled (SNMP may stay "Not in use" for a
  metrics-only device). Collection is a native Rust poller item
  (action 3, one bounded 5 s scrape per device per 60 s cycle,
  counter→rate with wrap/reset protection). Items the exporter
  does not provide — CDB blocked QPS/% (dnstap-only today;
  `/metrics` `blocked_total` is dnsdist drops and is graphed as
  Drops), NXDOMAIN/REFUSED/timeouts, latency avg/p95, per-qtype
  and per-downstream series — are listed as unsupported in Create
  Graphs, never fabricated, and appear automatically if a future
  exporter publishes them.
  **Backend-only install (no dashboard)?** `/metrics` is served by
  the dashboard, and dnsdist/Unbound have no SNMP agent of their
  own — host SNMP alone has no DNS QPS. Pick **Metrics Source:
  Backend only — SNMP extend** on the device instead: install the
  small net-snmp extend script from
  [`deploy/cegatan-snmp/`](deploy/cegatan-snmp/README.md) on the
  DNS host (reads dnsdist web API + `unbound-control` locally,
  prints `key=value` counters), and Bidara polls that one OID with
  the device's normal SNMP credentials — same agent as
  CPU/RAM/disk/interface, no extra port, same QPS/cache/health
  graphs. Step-by-step setup is in that folder's README and in the
  device form.

## External API (`/api/v1`)

Other applications can read graph, device and monitor data with a
per-application API token. An admin creates tokens in
**Utilities → API Access**: name, read-only scopes (`graphs:read`,
`devices:read`, `monitor:read`), optional device/graph ACL, expiry,
and a per-minute rate limit. The token (`bidara_live_...`) is shown
**once** and stored only as a SHA-256 hash; revoke or rotate it in
the same menu (revocation is immediate). Authenticate with either
header:

```bash
curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/graphs?q=traffic&per_page=5"
curl -H "X-API-Key: bidara_live_..." \
  "http://HOST:8383/api/v1/graphs/6114/data?range=24h"
curl -H "Authorization: Bearer bidara_live_..." \
  "http://HOST:8383/api/v1/graphs/6114/data?from=1766000000&to=1766086400&step=300"
curl -H "Authorization: Bearer bidara_live_..." http://HOST:8383/api/v1/devices
curl -H "Authorization: Bearer bidara_live_..." http://HOST:8383/api/v1/status
curl -H "Authorization: Bearer bidara_live_..." -o graph.png \
  "http://HOST:8383/api/v1/graphs/6114/export.png?range=24h"
```

Endpoints: `GET /api/v1/graphs` (search `q`, `device_id`, pagination
`page`/`per_page` ≤ 100), `GET /api/v1/graphs/{id}` (metadata +
series legend), `GET /api/v1/graphs/{id}/data` (`range`
`1h|6h|24h|7d|30d|1y` or `from`/`to`/`step` epoch seconds, max 2000
points, auto-downsampled via Timescale aggregates; returns
`timestamps` plus per-series `values` aligned to them, `null` = gap,
graph `unit`, current/average/maximum), `GET
/api/v1/graphs/{id}/export.png`, `GET /api/v1/devices`,
`GET /api/v1/devices/{id}/graphs`, `GET /api/v1/status` (monitor
summary + down devices). Errors are JSON
`{"error":{"code":...,"message":...}}`: 401 missing/invalid/revoked/
expired token, 403 scope or ACL, 404 not found, 429 rate limit.
OpenAPI spec: `GET /api/v1/openapi.json`.

## Security notes

- Dependencies are audited with `cargo audit` (RustSec); the vendored
  uPlot is kept on a CVE-fixed release. Frontend sends CSP,
  `X-Content-Type-Options: nosniff`, and frame-deny headers.
- Default deny RBAC; server-side enforcement on pages, APIs, exports,
  reports, and the Telegram bot.
- Backup credentials and the Telegram bot token are encrypted at rest
  (ChaCha20-Poly1305, `BIDARA_SECRET_KEY`) and never displayed or
  logged. Enter secrets only in dashboard forms, never in chat.
- Imported SNMP communities are stored as imported from Cacti;
  encrypting them at rest is on the roadmap. Do not expose the
  dashboard publicly; bind LAN and/or put it behind a TLS reverse
  proxy (`BIDARA_COOKIE_SECURE=1`).

## Roadmap / known limits

- Full CRUD for every console menu (some pages are still list/view),
  aggregate graph builder.
- More native plugin features (MikroTik users, Weathermap via plugin
  base, thold-style thresholds beyond capacity watch, syslog, …).
- MikroTik backup via API method; backup restore.
- SNMP v3; SNMP community encryption at rest.
- Optional one-time RRD history import into aggregates; retention
  policy tuning UI.
- Real-device validation of router backup and the Telegram bot in
  each deployment (both are config-driven and tested without live
  credentials).

## Documentation

- `docs/INSTALL.md` — container vs native install details
- `docs/TUNING.md` — PostgreSQL/Timescale, Monitor query, and poller tuning by host size
- `docs/ARCHITECTURE.md` — architecture and migration plan
- `docs/MENU-PARITY.md` — Cacti menu parity checklist

## Credits

Bidara is inspired by and migrates from **Cacti 0.8.8h** — the menu
structure, workflow, and graph conventions follow Cacti, which is an
open-source project released under the GPL. Thank you to the Cacti
project and its community; Bidara is a clean-room Rust rewrite and
does not include Cacti code.

Thanks also to [uPlot](https://github.com/leeoniya/uPlot) (MIT,
vendored in `assets/vendor/`), [TimescaleDB](https://www.timescale.com/),
PostgreSQL, Axum/Tokio, and DejaVu fonts (`assets/fonts/`).

## License

Bidara's own code is released under the [MIT License](LICENSE).
Vendored components keep their own licenses (uPlot MIT, DejaVu font
license in `assets/fonts/LICENSE-DejaVu.txt`). The Bidara logo artwork
remains the property of its owner.
