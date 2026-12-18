# Bidara — Pilihan Install: Container atau Native

Dua jalur resmi, **pilihan di tangan user saat install**. Keduanya
menjalankan binary Rust yang sama, database PostgreSQL + TimescaleDB,
timezone **Asia/Jakarta** (host + container + database), dashboard
bind LAN saja (bukan publik), DB hanya loopback/LAN.

Contoh di bawah memakai placeholder; sesuaikan IP LAN dan
password dengan lingkungan masing-masing.

## A. Container (Docker Compose)

Prasyarat: Docker + Compose plugin.

```bash
cp .env.example .env        # isi BIDARA_DB_PASSWORD, BIDARA_BIND_IP (IP LAN), chmod 600 .env
docker compose up -d --build
# dashboard: http://<BIDARA_BIND_IP>:8383/
```

- Service: `frontend` (nginx, aset statis + login, bind
  `${BIDARA_BIND_IP}:8383`, pintu masuk tunggal), `server`
  (backend Axum, hanya jaringan internal compose), `db`
  (timescale/timescaledb pg16, volume `bidara-db` persisten, port
  host hanya `127.0.0.1:5432`), `poller` (profile `poller`),
  `import` (profile `import`, sekali jalan). Frontend bukan React:
  HTML/CSS/vanilla JS + uPlot vendored, tanpa Node/CDN.
- Migrasi SQL jalan otomatis saat server/importer start
  (idempoten via tabel `schema_migrations`).
- Import metadata Cacti lama (read-only):
  isi `CACTI_DATABASE_URL` di `.env`, lalu
  `docker compose --profile import run --rm import`.
  Hapus `CACTI_DATABASE_URL` dari `.env` sesudahnya.
- Update: `docker compose up -d --build`. Backup DB:
  `docker compose exec db pg_dump -U bidara bidara > bidara.sql`.

## B. Native (systemd, tanpa container)

Prasyarat:

1. PostgreSQL 16 + ekstensi TimescaleDB native
   (`shared_preload_libraries='timescaledb'`, restart Postgres),
   database + user `bidara` dibuat, timezone DB Asia/Jakarta.
2. Rust toolchain untuk build, atau binary hasil build di mesin lain.
3. Timezone host: `timedatectl set-timezone Asia/Jakarta`.

```bash
cargo build --release
sudo bash deploy/native/install.sh
sudoedit /etc/bidara/bidara.env   # DATABASE_URL, BIDARA_LISTEN=127.0.0.1:8180 (backend; frontend nginx di 8383)
sudo systemctl restart bidara-server
# poller (tahap 3): sudo systemctl enable --now bidara-poller
# importer sekali jalan:
set -a; . /etc/bidara/bidara.env; bidara-import
```

File native: `deploy/native/install.sh`,
`deploy/native/bidara-server.service`,
`deploy/native/bidara-poller.service`,
`deploy/native/nginx-bidara.conf` (frontend nginx terpisah, aset di
`/usr/share/bidara-frontend`, listen 8383 proxy ke backend
127.0.0.1:8180), env di `/etc/bidara/bidara.env`
(640 root:bidara), binary di `/usr/local/bin/bidara-*`, user sistem
`bidara` tanpa shell.

## Catatan keamanan

- Password DB hanya di `.env`/`bidara.env` (600/640), tidak di repo.
- Dashboard jangan bind `0.0.0.0` publik; pakai IP LAN + firewall,
  atau reverse-proxy dengan TLS + auth (auth Bidara menyusul).
- Community SNMP hasil impor tersimpan plaintext (warisan Cacti);
  enkripsi at-rest wajib sebelum produksi, tidak ditampilkan di UI.
- Password user Cacti lama (MD5) tidak diimpor; semua user
  `must_change_password` sampai reset argon2id tersedia.

## Tahap 3: env tambahan

- `BIDARA_SECRET_KEY`: kunci enkripsi at-rest kredensial backup +
  token Telegram (isi acak panjang di `.env`, mode 600, jangan
  commit). Tanpa ini form menolak menyimpan secret.
- `BIDARA_DATA_DIR` / `BIDARA_BACKUP_DIR`: direktori data server
  (token bootstrap setup admin, file backup). Container memakai
  volume `bidara-data` di `/var/lib/bidara`.
- Poller: `BIDARA_POLL_*`, `BIDARA_SNMP_TIMEOUT_MS`,
  `BIDARA_SNMP_RETRIES` (lihat `.env.example`).
- Setup awal: buka `/login`, baca `bootstrap-token.txt` di
  direktori data server, set password admin. User impor lain
  must-reset; admin mengatur password awal + role/ACL di
  User Management.
- Bot Telegram: buat bot baru khusus Bidara via BotFather, isi
  token + tujuan (group/pribadi/keduanya) di Settings > Telegram.
- Bahasa default UI dashboard + bot Telegram: English.
