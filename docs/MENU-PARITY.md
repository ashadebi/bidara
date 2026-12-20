# Bidara — Paritas Menu/Fitur Cacti 0.8.8h

Menu/theme mengikuti tab Cacti user persis (`docs/CACTI-EXPLORE.md`,
2026-12-18): tab atas **console / graphs / monitor / Topologi**
(aktif merah-oranye, nonaktif biru), breadcrumb + "Logged in as …",
sidebar per seksi (heading abu `#9A9A9A`), pola list page
(filter `#B7C9D6`, header `#00438C`, zebra, checkbox + bulk action).
Plugin aktif menjadi **fitur native**; daftar native-plugin lengkap
antrean tahap 4. Semua menu difilter permission role dan
di-enforce server-side (default deny).

## Tab atas

| Tab | Route | Status tahap 3 |
|---|---|---|
| console | `/` | selesai: sambutan, versi, hitungan, ringkasan poller |
| graphs | `/graphs` | selesai: tree kiri, filter, grid thumbnail uPlot 2 kolom, detail 5 tumpuk Hourly–Yearly |
| monitor | `/admin/monitor` | selesai: grid kartu, legenda, status dari poller nyata |
| Topologi | `/topology` | selesai: render native SVG JSON kanonik 39/62, status live Monitor refresh 20 dtk, node down berkedip merah + suara alert (Enable Sound/Mute/volume/test), klik node ke graph device, ACL dihormati |

## Sidebar Console

| Section | Menu | Route | Status |
|---|---|---|---|
| Create | New Graphs | `/graphs/new` | placeholder jujur, builder tahap 4 |
| Management | Graph Management | `/admin/graphs` | list nyata + link Aggregate |
| Management | Graph Trees | `/admin/trees` | full customize: add/rename/duplicate/delete tree, item header/host/graph bersarang, reorder, pindah parent, sort manual/alphabetic/natural |
| Management | Data Sources | `/admin/data-sources` | list nyata, terfilter ACL client |
| Management | Retention & Aggregates | `/admin/retention` | continuous aggregate Timescale 5m/1h/1d (pengganti RRA) |
| Management | Devices | `/admin/devices` | CRUD penuh ala form host Cacti (SNMP/ping/availability/notes, Test SNMP/Ping, duplicate/disable/delete/bulk) + Create Graphs discovery OID |
| Management | Mikrotik Users | `/admin/mikrotik-users` | antrean native tahap 4 |
| Management | SuperLinks Pages | `/admin/superlinks` | Topologi native; lain tahap 4 |
| Collection Methods | Data Queries / Data Input Methods | `/admin/data-queries`, `/admin/data-inputs` | list nyata |
| Templates | Graph/Host/Data Templates | `/admin/*-templates` | list nyata |
| Templates | Map Templates | `/admin/map-templates` | antrean native tahap 4 |
| Import/Export | Import/Export Templates | `/admin/import`, `/admin/export` | tahap 4 |
| Configuration | Settings | `/admin/settings` | tab-tab Cacti + nilai impor |
| Configuration | Telegram | `/admin/telegram` | selesai: token masked terenkripsi, tujuan group/pribadi/keduanya, allowlist, test per tujuan |
| Configuration | Plugin Management | `/admin/plugins` | daftar UI vs DB + status native |
| Utilities | System Utilities | `/admin/utilities` | import terakhir + link |
| Utilities | Reports | `/admin/reports` | selesai: capacity watchlist upstream, threshold 80%, report otomatis/manual, riwayat, kirim Telegram |
| Utilities | Router Backups | `/admin/backups` | selesai: list, run-now, lihat/download, diff |
| Utilities | Poller | `/admin/poller` | selesai: statistik per tipe + alasan gagal |
| Utilities | Data Cleanup | `/admin/data-cleanup` | dry-run |
| Utilities | User Management | `/admin/users` | selesai: CRUD, role, ACL, override, matriks |
| Utilities | Logout User | `/logout` | selesai |

Terkait: Add Device `/admin/devices/new` (form + seksi Backup),
per-device `/admin/devices/{id}/backup`, Realtime
`/admin/realtime`, Aggregate `/admin/aggregate`, Audit Log
`/admin/audit`, Login `/login`, Ganti Password `/account/password`.

## Fitur inti tahap 3

| Fitur | Status | Catatan |
|---|---|---|
| Poller nyata | selesai | 60 dtk, siklus penuh ±15 dtk, dual-poll |
| SNMP v1/v2c GET/GETNEXT/GETBULK | selesai | BER native Rust, 500ms/3 retry |
| Script/script-server native | sebagian | ss_fping, ss_host_cpu/disk, mikrotik_temperature, snmpwalk_count, linux_memory, loadavg; unix_processes/users/partitions unsupported di container (ditandai+dihitung) |
| Graph uPlot + API + CDEF | selesai | 1h/6h/24h/7d/30d/1y, legend current/avg/max, errorimage native |
| Auth argon2id + session | selesai | setup via token bootstrap file server |
| RBAC + ACL client | selesai | Admin/Support/Client, matriks + override, default deny |
| Audit log | selesai | login, user/permission, backup, config |
| Router Backup | selesai | MikroTik .rsc, BSDRP, Linux/FreeBSD; 08:00/18:00 WIB; retensi d/w/m; method API belum |
| Bot Telegram | form+daemon selesai | bot menyusul; token diisi user di Settings |
| Reports / capacity watchlist | selesai | checklist graph upstream, kapasitas dibeli, evaluator 5 mnt, report + PNG + Telegram, legend graph di bawah |
| Topologi kanonik | selesai | `assets/topology.json` bersama Space |

## Antrean native-plugin tahap 4

Sudah native: aggregate (builder menyusul), errorimage, monitor,
realtime, routerconfigs, settings, superlinks (Topologi),
usertrack, rrdclean. Antrean: mikrotik, weathermap 0.98 (plugin
base), thold, autom8, clog, dsstats, fix64bit, gpsmap, hmib,
hostinfo, nectar, spikekill, syslog, docs, tools, reportit.
Not Installed UI: boost, cycle, flowview, npc, webseer.

## Keputusan tersisa

Retensi final, impor history RRD, aggregate builder + CRUD penuh,
prioritas native-plugin tahap 4, enkripsi community SNMP at-rest,
uji backup device nyata, token bot Telegram.
