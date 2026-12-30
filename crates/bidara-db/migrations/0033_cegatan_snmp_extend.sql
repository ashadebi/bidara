-- Bidara 0033: Cegatan DNS backend-only source.
-- metrics_source: 'http' (dashboard /metrics, default, unchanged) or
-- 'snmp_extend' (no dashboard: net-snmp extend script on the DNS host
-- outputs key=value counters, Bidara reads one OID via SNMP).
-- metrics_oid: extend output OID, empty = default token "cegatan".
BEGIN;

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS metrics_source TEXT NOT NULL DEFAULT 'http',
    ADD COLUMN IF NOT EXISTS metrics_oid TEXT NOT NULL DEFAULT '';

INSERT INTO data_input_methods (name, type_id)
SELECT 'Get Cegatan DNS Metrics (SNMP extend)', 2
WHERE NOT EXISTS (
    SELECT 1 FROM data_input_methods
    WHERE name = 'Get Cegatan DNS Metrics (SNMP extend)');

COMMIT;
