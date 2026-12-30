-- Bidara 0031: judul graph dinamis + refresh metadata hemat.
-- Judul graph tidak lagi teks mati: pola judul + placeholder
-- ({device} {ifName} {ifAlias} {vlan_id} {vlan_name}) disimpan,
-- graphs.title adalah hasil render terakhir dari metadata
-- tersimpan (tidak ada query SNMP saat halaman dibuka).
-- title_manual=true = override user, refresh tidak menimpa.
BEGIN;

ALTER TABLE graphs ADD COLUMN IF NOT EXISTS title_template TEXT;
ALTER TABLE graphs ADD COLUMN IF NOT EXISTS title_manual BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE graphs ADD COLUMN IF NOT EXISTS spec_key TEXT;
ALTER TABLE graphs ADD COLUMN IF NOT EXISTS meta_if_index BIGINT;
ALTER TABLE graphs ADD COLUMN IF NOT EXISTS meta_vlan_id BIGINT;

ALTER TABLE data_sources ADD COLUMN IF NOT EXISTS if_name TEXT;
ALTER TABLE data_sources ADD COLUMN IF NOT EXISTS vlan_id BIGINT;
ALTER TABLE data_sources ADD COLUMN IF NOT EXISTS vlan_name TEXT;

ALTER TABLE devices ADD COLUMN IF NOT EXISTS metadata_refreshed_at TIMESTAMPTZ;
ALTER TABLE devices ADD COLUMN IF NOT EXISTS metadata_changed INTEGER NOT NULL DEFAULT 0;

INSERT INTO settings (name, value) VALUES ('metadata_refresh_minutes', '30')
ON CONFLICT (name) DO NOTHING;

COMMIT;
