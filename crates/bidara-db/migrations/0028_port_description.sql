-- Port/interface description (SNMP ifAlias) disimpan di data source
-- supaya graph yang dibuat ulang tetap menampilkan description kecil
-- di bawah judul graph. Diisi discovery Create Graphs + backfill.
ALTER TABLE data_sources ADD COLUMN IF NOT EXISTS port_description TEXT;
