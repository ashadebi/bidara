-- Bidara 0002: metrik time-series pengganti file RRD.
-- Butuh ekstensi TimescaleDB. Tanpa RRD runtime: poller menulis sampel
-- mentah + rate terhitung ke hypertable; konsolidasi ala RRA digantikan
-- continuous aggregates; retensi digantikan retention policy.
BEGIN;

CREATE EXTENSION IF NOT EXISTS timescaledb;

-- Satu baris per sampel per series. 11.141 poller item/menit
-- ~= 16,0 juta baris/hari sebelum kompresi.
CREATE TABLE metric_samples (
    ts          TIMESTAMPTZ NOT NULL,
    series_id   BIGINT NOT NULL,
    raw_value   DOUBLE PRECISION,   -- nilai mentah dari poller
    rate        DOUBLE PRECISION,   -- hasil konversi DS type (per detik / gauge)
    PRIMARY KEY (series_id, ts)
);
SELECT create_hypertable('metric_samples', 'ts',
    chunk_time_interval => INTERVAL '1 day');

-- Kompresi kolom untuk chunk > 7 hari (estimasi 10-20x untuk data jaringan).
ALTER TABLE metric_samples SET (
    timescaledb.compress,
    timescaledb.compress_segmentby = 'series_id',
    timescaledb.compress_orderby = 'ts DESC'
);
SELECT add_compression_policy('metric_samples', INTERVAL '7 days');

-- Retensi data mentah 1 menit: 90 hari (profil Hourly/Daily lama jauh
-- lebih pendek; sesuaikan setelah konfirmasi kebutuhan historis).
SELECT add_retention_policy('metric_samples', INTERVAL '90 days');

-- Continuous aggregates pengganti konsolidasi RRA lama:
--   Daily  (steps 1,   rows 600)  -> bucket 1 menit,  retensi via raw
--   Weekly (steps 6,   rows 700)  -> bucket 6 menit  ~ 2,9 hari
--   Monthly(steps 24,  rows 775)  -> bucket 24 menit ~ 12,9 hari
--   Yearly (steps 288, rows 797)  -> bucket 288 menit ~ 159 hari
-- Bidara memperpanjang retensi agregat (disk murah, data berguna):
-- 5 menit / 90 hari, 1 jam / 2 tahun, 1 hari / 5 tahun.
CREATE MATERIALIZED VIEW metric_5m
WITH (timescaledb.continuous) AS
SELECT time_bucket(INTERVAL '5 minutes', ts) AS bucket,
       series_id,
       avg(rate) AS avg_rate,
       max(rate) AS max_rate,
       min(rate) AS min_rate,
       count(rate) AS samples
FROM metric_samples
GROUP BY bucket, series_id
WITH NO DATA;

CREATE MATERIALIZED VIEW metric_1h
WITH (timescaledb.continuous) AS
SELECT time_bucket(INTERVAL '1 hour', ts) AS bucket,
       series_id,
       avg(rate) AS avg_rate,
       max(rate) AS max_rate,
       min(rate) AS min_rate,
       count(rate) AS samples
FROM metric_samples
GROUP BY bucket, series_id
WITH NO DATA;

CREATE MATERIALIZED VIEW metric_1d
WITH (timescaledb.continuous) AS
SELECT time_bucket(INTERVAL '1 day', ts) AS bucket,
       series_id,
       avg(rate) AS avg_rate,
       max(rate) AS max_rate,
       min(rate) AS min_rate,
       count(rate) AS samples
FROM metric_samples
GROUP BY bucket, series_id
WITH NO DATA;

SELECT add_continuous_aggregate_policy('metric_5m',
    start_offset => INTERVAL '1 day', end_offset => INTERVAL '5 minutes',
    schedule_interval => INTERVAL '5 minutes');
SELECT add_continuous_aggregate_policy('metric_1h',
    start_offset => INTERVAL '3 days', end_offset => INTERVAL '1 hour',
    schedule_interval => INTERVAL '1 hour');
SELECT add_continuous_aggregate_policy('metric_1d',
    start_offset => INTERVAL '7 days', end_offset => INTERVAL '1 day',
    schedule_interval => INTERVAL '1 day');

SELECT add_retention_policy('metric_5m', INTERVAL '90 days');
SELECT add_retention_policy('metric_1h', INTERVAL '2 years');
SELECT add_retention_policy('metric_1d', INTERVAL '5 years');

COMMIT;
