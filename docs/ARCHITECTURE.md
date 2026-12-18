# Bidara — Arsitektur

Pengganti Cacti 0.8.8h dalam Rust. Menu sama, tanpa RRD, graph modern,
plugin base siap. Inventory sistem lama: [INVENTORY.md](INVENTORY.md).
Paritas menu: [MENU-PARITY.md](MENU-PARITY.md).

## Keputusan final

| Hal | Keputusan | Status |
|---|---|---|
| Bahasa | Rust (SOP user 2026-12-14) | final |
| Database | **PostgreSQL + TimescaleDB** | **disetujui eksplisit user 2026-12-18** |
| Graph | uPlot (canvas, client-side) dari API JSON | usulan, belum dikonfirmasi |
| Menu | Sama seperti Cacti 0.8.8h | final (permintaan user) |
| Theme | Dimiripkan Cacti lama (layout + palet `main.css`), logo Bidara baru | final (permintaan user) |
| Plugin | Base dulu (manifest/registry/hook), runtime WASM wasmtime | final |
| Plugin aktif lama | aggregate/errorimage/monitor/realtime/rrdclean/settings jadi **fitur native**; Weathermap dll menyusul via plugin base | final (user 2026-12-18) |
| Install | Dua jalur: container (compose) atau native (systemd), pilihan user; container atau native | final (user 2026-12-18) |
| Timezone | Asia/Jakarta (tampil), simpan UTC `timestamptz` | SOP user |
| Visibilitas | Semua fitur backend tampil & terkelola di dashboard | SOP user 2026-12-18 |

## Komponen (Cargo workspace)

```
crates/
  bidara-core    tipe domain, rate DS, menu parity, plugin API
  bidara-db      migrasi SQL Postgres+Timescale (0001 metadata,
                 0002 metrik hypertable, 0003 user/plugin)
  bidara-server  Axum: dashboard, /health, /api/menu, logo
  bidara-poller  scheduler + trait DataInput (SNMP/script/script-server)
```

Alur data:

```
device --SNMP/script--> bidara-poller --rate--> metric_samples (hypertable)
                                                      |
                            continuous aggregates 5m/1h/1d
                                                      |
browser <-- frontend nginx (statis+login, proxy) <-- bidara-server backend <--------+
                     ^
              metadata Postgres (devices, series, graphs, trees, users)
```

## Mapping konsep Cacti -> Bidara

| Cacti 0.8.8h | Bidara |
|---|---|
| host | `devices` |
| data_local + data_template_rrd | `series` (satu baris per DS) |
| file `.rrd` | baris `metric_samples` (hypertable) |
| rra (steps/rows) | `retention_profiles` + continuous aggregate + retention policy |
| konsolidasi AVERAGE/MAX | `avg/max/min(rate)` di aggregate 5m/1h/1d |
| graph_local + graph_templates_item | `graphs` + `graph_items` |
| cdef | `cdefs` (JSONB) dievaluasi di API graph |
| graph_tree | `graph_trees` + `graph_tree_items` |
| data_input | `data_input_methods` + trait `DataInput` |
| snmp_query + XML resource | `data_queries`, XML diimpor apa adanya |
| poller.php + Spine | `bidara-poller` (async, semaphore concurrency) |
| script_server.php | worker pool persisten di poller |
| user_auth + realm | `users` + `realms` + `user_realms` |
| plugin_config/hooks | `plugins` + manifest TOML + registry |
| graph_image.php (PNG RRDtool) | uPlot + endpoint JSON series |
| settings | `settings`, semua tampil di halaman Settings |

### DS type & rate

GAUGE apa adanya; COUNTER `(cur-prev)/dt` dengan wrap 32/64-bit
(sekali tambah 2^bits) dan penolakan delta tak masuk akal via
`max_value` (padanan RRDtool max); DERIVE boleh negatif; ABSOLUTE
`cur/dt`. Sampel gagal = gap (NULL), bukan nol palsu. Implementasi +
test: `bidara_core::rate`. Data nyata: GAUGE 3.693, COUNTER 11.011.

### Retensi: lama vs Bidara

Profil lama sangat pendek (Daily hanya 10 jam pada step 60 dtk).
Bidara memperpanjang karena disk murah: raw 1 menit 90 hari,
aggregate 5 menit 90 hari, 1 jam 2 tahun, 1 hari 5 tahun
(`migrations/0002_metrics.sql`). Angka ini usulan — konfirmasi user
sebelum produksi.

## Volume & sizing TimescaleDB

- 11.141 poller item / 60 dtk = **16.043.040 sampel/hari**,
  ~482 juta/bulan raw.
- Baris mentah (ts, series_id, raw, rate) ± 64–96 byte + index
  sebelum kompresi: ± 1,0–1,5 GB/hari; chunk harian + kompresi
  kolom setelah 7 hari (umumnya 10–20x pada data jaringan) ->
  raw 90 hari terkompresi diperkirakan **15–40 GB**. Aggregate
  5m/1h/1d jauh lebih kecil (5m: 3,2 jt baris/hari sebelum kompresi).
- Bandingkan RRD lama: 4,6 GB total tapi retensi efektif hanya
  ~159 hari pada resolusi 288 menit dan 10 jam pada 1 menit.
- Rekomendasi awal: VM/container Postgres+Timescale 4 vCPU, RAM 8 GB,
  disk SSD 200 GB (headroom >5x estimasi), backup `pg_dump`/WAL.
  Poller+server Rust ringan, bisa satu host dengan DB untuk awal,
  pisahkan bila dual-poll membuktikan beban.

## Plugin API (base tahap 1)

- Manifest TOML: `name` (slug), `display_name`, `version`, `author`,
  `hooks` (`menu`, `data_input`, `graph_type`, `settings`,
  `poller_event`, `permission`), entri menu.
- Registry runtime + tabel `plugins`/`plugin_settings`; state
  installed/active/disabled tampil di Plugin Management.
- Runtime menyusul: WASM Component Model (wasmtime), sandbox tanpa
  akses FS/jaringan kecuali capability yang dideklarasikan manifest
  dan disetujui di UI. Tidak ada ABI native `.so`.
- Plugin aktif lama jadi fitur native (bukan plugin): aggregate,
  monitor, realtime, settings, rrdclean->Data Cleanup dry-run,
  errorimage->placeholder graph bawaan. Plugin masa depan via base
  ini: Weathermap, mikrotik, gpsmap (tidak aktif di lama).

## Theme

Layout top bar + menu kiri seperti Cacti lama, palet nyata dari
`include/main.css`: biru `#00438c`, page head `#a9a9a9`, nav `#F5F5F5`
border `#aaaaaa`, zebra `#F5F5F5`/`#E5E5E5`, aksen `#E7E9F2`/`#D2D6E7`,
header tabel `#6d88ad`, font Verdana 10px. Logo memakai logo Bidara
baru di `assets/` (varian A terpasang di `/assets/logo.png`), bukan
logo Cacti.

## Rencana migrasi bertahap

1. **Tahap 1 (ini)**: inventory, arsitektur, scaffold compile+test,
   skema DB, dashboard skeleton menu parity + theme.
2. **Tahap 2 — importer metadata + deploy container (SELESAI 2026-12-18)**:
   container (dashboard bind LAN, DB loopback), opsi install native/container di `docs/INSTALL.md`.
   Impor idempoten terverifikasi 2x jalan: 368 devices, 7.307 data
   sources, 14.502 series, 6.961 graphs, 98.710 graph items, 11.141
   poller items, 12 users tanpa password MD5, 253 settings (5 sensitif
   dilewati), aggregate color templates 4/44, kandidat cleanup 25.536.
   Dashboard menampilkan Console/Devices/Monitor/Aggregate/Realtime
   (kerangka)/Data Cleanup dry-run/Settings.
3. **Tahap 3 — poller nyata + dual-poll**: SNMP v1/v2c (v3 menyusul,
   data lama 0 host v3), script & script-server inputs (ss_fping,
   mikrotik_temperature, dll), tulis hypertable, jalan berdampingan
   dengan Cacti lama minimal 1 minggu, bandingkan rate per series
   (toleransi selisih waktu polling), dashboard graph uPlot +
   halaman CRUD per menu.
4. **Tahap 4 — history RRD (opsional, sekali jalan)**: `rrdtool xport`
   7.312 file -> aggregate 1h/1d (resolusi lama terbatas), tanpa RRD
   jadi dependensi runtime. Keputusan user: perlu/tidak.
5. **Tahap 5 — cutover**: matikan cron poller lama, arahkan user ke
   Bidara, Cacti lama read-only sebagai arsip, rotasi kredensial lama
   (termasuk private key yang pernah terpaste di chat dan community
   SNMP yang tersimpan plaintext di DB lama — enkripsi at-rest di
   Bidara sebelum produksi).
6. **Tahap 6 — plugin eksternal**: runtime WASM + Weathermap dll.
   Fitur native (aggregate/monitor/realtime/settings/cleanup)
   disempurnakan bertahap: aggregate builder, realtime live.

## Keamanan/catatan

- Server lama hanya disentuh read-only; tidak ada perubahan apa pun.
- Community SNMP & password di DB lama plaintext (pola Cacti lama);
  Bidara wajib enkripsi at-rest + tidak pernah menampilkan secret di UI.
- Jangan commit/push tanpa perintah eksplisit user.

## Tahap 3 (2026-12-18): poller, graph, auth/RBAC, backup, Telegram, Topologi

- **Poller nyata** (`bidara-poller`): baca `poller_items`, siklus 60
  detik selaras menit, konkurensi 256 job global / 4 per device,
  SNMP v1/v2c client BER native (GET batched 25 OID, GETNEXT v1,
  GETBULK v2c), timeout 500 ms / 3 retry. Rate COUNTER (wrap
  32/64)/GAUGE/DERIVE/ABSOLUTE via `bidara_core::rate`, tulis batch
  `metric_samples`, statistik `poller_runs` + status item tampil di
  halaman Poller/Console. Siklus penuh 11.141 item ±15 detik.
- **Script native**: ss_fping (ICMP native), ss_host_cpu,
  ss_host_disk, mikrotik_temperature, snmpwalk_count,
  linux_memory, loadavg. unix_processes/users/partitions
  unsupported di container (ditandai, dihitung, tampil di UI).
- **Graph uPlot** ter-vendor (`assets/vendor/`, bukan CDN): API
  `/api/graphs/{id}/series?range=1h|6h|24h|7d|30d|1y` dari raw /
  aggregate 5m/1h/1d, gap = null, CDEF lama dievaluasi per titik
  (bytes→bits, advanced ping), legend current/average/maximum,
  placeholder errorimage native. Realtime live refresh 10 detik.
- **Menu/theme persis tab Cacti user** (`CACTI-EXPLORE.md`): tab
  console/graphs/monitor/Topologi, sidebar persis, pola list page.
- **Topologi**: satu JSON kanonik `assets/topology.json` (39
  router/62 link) bersama Space "Topologi Router Turbo" — Space
  dibangun darinya, tab Topologi Bidara membaca file yang sama
  (ter-embed saat build), edit lewat chat mengupdate JSON lalu
  keduanya. Render native SVG + ring status poller; tanpa
  iframe/share publik (IP internal).
- **Auth/RBAC**: login argon2id, session cookie HttpOnly/SameSite
  (token ter-hash di DB), setup awal admin via token bootstrap
  file mode 600 di direktori data server. Role Admin/Support
  (NOC)/Client (viewer), matriks permission per menu/aksi
  (default kode + override role + override user), ACL
  device/tree client, default deny, enforcement middleware +
  filter query + API. Audit log native usertrack.
- **Router Backup native** (routerconfigs, model mt-backup):
  config per device (form Add/Edit Device seksi Backup), engine
  SSH MikroTik `/export` .rsc, BSDRP direktori (etc/rc.conf,
  etc/local/bird.conf, cfg/*, checkpoint Titian, _meta/_symlinks),
  Linux/FreeBSD .txt per section; jadwal 08:00/18:00 WIB, retensi
  daily/weekly/monthly, diff/download/run-now, kredensial
  ChaCha20-Poly1305 at-rest (kunci `BIDARA_SECRET_KEY` env).
  Method API belum diimplementasikan (SSH jalan). Restore bukan v1.
- **Bot Telegram** (bot baru khusus Bidara, bukan @cegatandnsbot):
  form Settings > Telegram — token masked terenkripsi (kosong
  default, bot belum aktif), tujuan update per baris
  group/chat pribadi/keduanya dengan jenis update per tujuan +
  test per tujuan, allowlist command terpisah. Daemon long-polling
  Rust: menu inline mencerminkan semua menu Bidara, scope user
  terhubung via `telegram_chat_id`, alert transisi device
  anti-flap, backup, poller terlambat, ringkasan harian.
- Migrasi DB kini 8 (0007 backup+telegram, 0008 auth/RBAC).

## Reports + capacity watchlist (2026-12-18)

- Menu Utilities > Reports (`/admin/reports`, permission
  `reports.view/manage/send`; support view+manage, client view
  ACL-filtered, send admin default).
- `capacity_watchlist` (migrasi 0010): satu entri per graph,
  tag (default Upstream), kapasitas dibeli (bps), threshold %
  (default 80), arah inbound/outbound/max, jendela evaluasi
  peak15/avg1h/sustained15, cooldown reminder, auto-send +
  tujuan Telegram terpilih, alasan report. Form yang sama tampil
  di graph detail + thumbnail (checklist "Capacity watch /
  Upstream"); kapasitas dari judul graph hanya saran prefill.
- Evaluator tiap 5 menit: utilisasi dari data 1 jam terakhir,
  status Normal/Warning (>=threshold)/Critical (>=95%);
  crossing -> report `auto`, reminder sesuai cooldown, turun di
  bawah threshold-5 -> report `recovery`. Anti-spam via
  `alert_active` + `last_alert_at`.
- `capacity_reports`: snapshot item (kapasitas, current/average/
  peak, utilisasi, status), alasan, trigger, status kirim.
  Download HTML mandiri dengan PNG graph (legend di bawah)
  ter-embed; kirim Telegram = ringkasan teks + foto PNG per
  graph ke tujuan group/pribadi/keduanya; bot belum aktif =
  status jujur `bot_inactive`, report tetap di riwayat.
- Legend graph (detail/thumbnail/Realtime/Advanced Ping + export
  PNG) berada di BAWAH plot (keputusan user 2026-12-18).
