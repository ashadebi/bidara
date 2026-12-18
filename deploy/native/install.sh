#!/bin/bash
# Bidara — install NATIVE (tanpa container). Jalankan sebagai root
# dari root repo setelah `cargo build --release`.
# Prasyarat: PostgreSQL 16 + ekstensi TimescaleDB terpasang native
# (paket timescale dari repo Timescale/apt.postgresql.org), database
# `bidara` + user `bidara` sudah dibuat, timezone host Asia/Jakarta:
#   timedatectl set-timezone Asia/Jakarta
#   psql: ALTER DATABASE bidara SET timezone TO 'Asia/Jakarta';
#         shared_preload_libraries='timescaledb' di postgresql.conf
set -euo pipefail

SRC_BIN="${1:-target/release}"
for b in bidara-server bidara-poller bidara-import; do
    test -x "$SRC_BIN/$b" || { echo "binary $SRC_BIN/$b tidak ada — cargo build --release dulu"; exit 1; }
done

id bidara >/dev/null 2>&1 || useradd --system --home /nonexistent --shell /usr/sbin/nologin bidara
install -m 0755 "$SRC_BIN/bidara-server" /usr/local/bin/bidara-server
install -m 0755 "$SRC_BIN/bidara-poller" /usr/local/bin/bidara-poller
install -m 0755 "$SRC_BIN/bidara-import" /usr/local/bin/bidara-import

install -d -m 0750 -o root -g bidara /etc/bidara
install -d -m 0750 -o bidara -g bidara /var/lib/bidara /var/lib/bidara/backups
if [ ! -f /etc/bidara/bidara.env ]; then
    umask 027
    cat > /etc/bidara/bidara.env <<'EOF'
# Bidara native — chmod 640, jangan commit.
BIDARA_LISTEN=127.0.0.1:8180
DATABASE_URL=postgres://bidara:GANTI_PASSWORD@127.0.0.1:5432/bidara
# CACTI_DATABASE_URL=mysql://user:password@host-cacti:3306/newcacti88h
EOF
    chown root:bidara /etc/bidara/bidara.env
    chmod 640 /etc/bidara/bidara.env
    echo ">> Edit /etc/bidara/bidara.env (password DB + bind LAN bila perlu)"
fi

# Frontend terpisah (nginx): aset statis + login, proxy ke backend
# 127.0.0.1:8180. Backend tidak terjangkau langsung dari LAN.
install -d -m 0755 /usr/share/bidara-frontend/assets
install -m 0644 frontend/login.html frontend/backend-down.html /usr/share/bidara-frontend/
install -m 0644 assets/bidara.css assets/bidara-graph.js assets/logo.png /usr/share/bidara-frontend/assets/
install -m 0644 assets/favicon-64.png /usr/share/bidara-frontend/assets/favicon.png
install -m 0644 assets/vendor/uPlot.iife.min.js assets/vendor/uPlot.min.css /usr/share/bidara-frontend/assets/
if command -v nginx >/dev/null; then
    install -m 0644 deploy/native/nginx-bidara.conf /etc/nginx/conf.d/bidara.conf
    nginx -t && systemctl reload-or-restart nginx
    echo ">> Frontend nginx aktif di port 8383 (sesuaikan listen/bind di /etc/nginx/conf.d/bidara.conf)"
else
    echo ">> nginx belum terpasang: install nginx lalu salin deploy/native/nginx-bidara.conf ke /etc/nginx/conf.d/bidara.conf"
fi

install -m 0644 deploy/native/bidara-server.service /etc/systemd/system/
install -m 0644 deploy/native/bidara-poller.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now bidara-server
# Poller nyata tahap 3; unit siap tapi tidak diaktifkan otomatis:
# systemctl enable --now bidara-poller
echo "Bidara native terpasang. Migrasi DB jalan otomatis saat server start."
echo "Importer sekali jalan: set CACTI_DATABASE_URL lalu:"
echo "  set -a; . /etc/bidara/bidara.env; bidara-import"
