-- Bidara 0025: Cegatan DNS host template.
-- Metric source: Cegatan dashboard Prometheus /metrics (allowlist +
-- optional Bearer token). Per-device metrics URL + encrypted token
-- live on the device row; poller action 3 = native HTTP scrape.
BEGIN;

ALTER TABLE devices
    ADD COLUMN IF NOT EXISTS metrics_url TEXT NOT NULL DEFAULT '',
    ADD COLUMN IF NOT EXISTS metrics_token_enc TEXT;

INSERT INTO host_templates (name)
SELECT 'Cegatan DNS'
WHERE NOT EXISTS (SELECT 1 FROM host_templates WHERE name = 'Cegatan DNS');

INSERT INTO graph_templates (name)
SELECT v.name FROM (VALUES
    ('Cegatan DNS - QPS'),
    ('Cegatan DNS - Blocked'),
    ('Cegatan DNS - Cache'),
    ('Cegatan DNS - Response Codes'),
    ('Cegatan DNS - Latency'),
    ('Cegatan DNS - Query Types'),
    ('Cegatan DNS - Downstream'),
    ('Cegatan DNS - Health'),
    ('Cegatan DNS - Host')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM graph_templates g WHERE g.name = v.name);

INSERT INTO data_queries (name, xml_path)
SELECT 'Bidara - Cegatan DNS metrics discovery', 'bidara://discovery/cegatan-dns'
WHERE NOT EXISTS (
    SELECT 1 FROM data_queries WHERE name = 'Bidara - Cegatan DNS metrics discovery');

INSERT INTO data_input_methods (name, type_id)
SELECT 'Get Cegatan DNS Metrics (HTTP)', 2
WHERE NOT EXISTS (
    SELECT 1 FROM data_input_methods WHERE name = 'Get Cegatan DNS Metrics (HTTP)');

COMMIT;
