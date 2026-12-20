-- Bidara 0015: field Add/Edit Device ala Cacti lama + kredensial
-- SNMP terenkripsi at-rest (ChaCha20-Poly1305, BIDARA_SECRET_KEY).
BEGIN;
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS snmp_max_oid INTEGER NOT NULL DEFAULT 10,
    ADD COLUMN IF NOT EXISTS ping_port INTEGER,
    ADD COLUMN IF NOT EXISTS ping_timeout_ms INTEGER NOT NULL DEFAULT 500,
    ADD COLUMN IF NOT EXISTS ping_retries SMALLINT NOT NULL DEFAULT 3,
    ADD COLUMN IF NOT EXISTS notes TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS snmp_community_enc TEXT,
    ADD COLUMN IF NOT EXISTS snmp_v3_username TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS snmp_v3_auth_protocol TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS snmp_v3_auth_password_enc TEXT,
    ADD COLUMN IF NOT EXISTS snmp_v3_priv_protocol TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS snmp_v3_priv_password_enc TEXT;
COMMIT;
