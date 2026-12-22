-- Bidara 0019: SNMPv3 context name (USM penuh di poller/server).
-- Field v3 lain (username/auth/priv + password terenkripsi) sudah
-- ada sejak 0015; context name dipakai sebagian vendor (mis. Huawei
-- context untuk VPN instance). Kosong = context default.
BEGIN;
ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS snmp_v3_context_name TEXT NOT NULL DEFAULT '';
COMMIT;
