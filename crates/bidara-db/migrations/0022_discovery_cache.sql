-- Bidara 0022: cache hasil probe + discovery SNMP per device.
-- Diisi saat Save device (probe + discovery penuh) dan saat
-- Refresh/Rediscover di halaman Create Graphs, supaya halaman
-- Create Graphs tampil seketika dari cache tanpa query ulang.
-- fingerprint = hash field yang memengaruhi discovery (hostname,
-- description, template, versi/port SNMP, kredensial terenkripsi,
-- field v3); cache hanya dipakai bila fingerprint masih cocok.
-- status: 'ok' (merespon, specs terisi), 'error' (tidak merespon;
-- specs lama dipertahankan hanya bila fingerprint sama),
-- 'skipped' (SNMP not in use).
BEGIN;

CREATE TABLE IF NOT EXISTS device_discovery_cache (
    device_id       BIGINT PRIMARY KEY REFERENCES devices(id) ON DELETE CASCADE,
    fingerprint     TEXT NOT NULL DEFAULT '',
    status          TEXT NOT NULL DEFAULT 'error',
    error           TEXT NOT NULL DEFAULT '',
    sys_name        TEXT NOT NULL DEFAULT '',
    sys_descr       TEXT NOT NULL DEFAULT '',
    interface_count BIGINT,
    item_count      BIGINT NOT NULL DEFAULT 0,
    specs           JSONB NOT NULL DEFAULT '[]'::jsonb,
    notes           JSONB NOT NULL DEFAULT '[]'::jsonb,
    discovered_at   TIMESTAMPTZ,
    probed_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);

COMMIT;
