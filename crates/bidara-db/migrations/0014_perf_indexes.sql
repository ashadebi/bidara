-- Bidara 0014: performa (audit 2026-12-20).
-- Monitor/Topologi 5,5 dtk & Devices 3,3 dtk karena subquery
-- berkorelasi per device tanpa index pendukung; graph series API
-- memindai graph_items (98 ribu baris) tanpa index graph_id.
BEGIN;

CREATE INDEX IF NOT EXISTS series_data_source_idx
    ON series (data_source_id, name);
CREATE INDEX IF NOT EXISTS graphs_device_idx
    ON graphs (device_id);
CREATE INDEX IF NOT EXISTS graph_items_graph_idx
    ON graph_items (graph_id, sequence, id);

-- Continuous aggregate: real-time (materialized_only=false) supaya
-- graph 24h/7d menampilkan menit terakhir, bukan berhenti di
-- end_offset policy. Refresh dipersempit: poller hanya menulis data
-- kini, offset 1 hari tiap 5 menit tidak perlu.
ALTER MATERIALIZED VIEW metric_5m
    SET (timescaledb.materialized_only = false);
ALTER MATERIALIZED VIEW metric_1h
    SET (timescaledb.materialized_only = false);
ALTER MATERIALIZED VIEW metric_1d
    SET (timescaledb.materialized_only = false);

SELECT remove_continuous_aggregate_policy('metric_5m', if_exists => true);
SELECT add_continuous_aggregate_policy('metric_5m',
    start_offset => INTERVAL '6 hours', end_offset => INTERVAL '5 minutes',
    schedule_interval => INTERVAL '5 minutes');
SELECT remove_continuous_aggregate_policy('metric_1h', if_exists => true);
SELECT add_continuous_aggregate_policy('metric_1h',
    start_offset => INTERVAL '2 days', end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour');

COMMIT;
