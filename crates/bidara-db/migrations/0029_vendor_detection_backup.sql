-- Bidara 0029: deteksi vendor otomatis per device (template ->
-- sysObjectID enterprise -> sysDescr) supaya Router Backup tahu
-- metode yang benar per vendor: MikroTik, Juniper Junos, Cisco
-- Nexus, ZTE, Huawei, BSDRP, Linux, FreeBSD.
BEGIN;

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS detected_vendor TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS detected_model TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS detection_source TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS sys_object_id TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS detected_at TIMESTAMPTZ;

-- Jenis backup per vendor; 'auto' = ikuti hasil deteksi.
ALTER TABLE backup_configs
    DROP CONSTRAINT IF EXISTS backup_configs_device_type_check;
ALTER TABLE backup_configs
    ADD CONSTRAINT backup_configs_device_type_check
    CHECK (device_type IN ('auto','mikrotik','juniper','cisco-nexus',
                           'zte','huawei','tp-link','bsdrp','linux','freebsd'));

-- Semua device yang sudah ada langsung punya baris backup config
-- (nonaktif, menunggu kredensial) supaya tampil di menu Router
-- Backups dan tinggal diisi username/password lalu Backup Now.
INSERT INTO backup_configs (device_id)
SELECT id FROM devices
ON CONFLICT (device_id) DO NOTHING;

COMMIT;
