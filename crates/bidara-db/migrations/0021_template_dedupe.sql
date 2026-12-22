-- Bidara 0021: server+poller start bersamaan bisa menjalankan seed 0020
-- dua kali (race schema_migrations). Dedupe template per nama (simpan id
-- terkecil, arahkan FK), lalu kunci unik nama agar tidak terulang.
BEGIN;

UPDATE devices d SET host_template_id = m.keep_id
FROM (SELECT name, MIN(id) AS keep_id FROM host_templates GROUP BY name) m
JOIN host_templates h ON h.name = m.name
WHERE d.host_template_id = h.id AND h.id <> m.keep_id;
DELETE FROM host_templates h
USING (SELECT name, MIN(id) AS keep_id FROM host_templates GROUP BY name) m
WHERE h.name = m.name AND h.id <> m.keep_id;

UPDATE graphs g SET graph_template_id = m.keep_id
FROM (SELECT name, MIN(id) AS keep_id FROM graph_templates GROUP BY name) m
JOIN graph_templates t ON t.name = m.name
WHERE g.graph_template_id = t.id AND t.id <> m.keep_id;
UPDATE graph_items gi SET graph_template_id = m.keep_id
FROM (SELECT name, MIN(id) AS keep_id FROM graph_templates GROUP BY name) m
JOIN graph_templates t ON t.name = m.name
WHERE gi.graph_template_id = t.id AND t.id <> m.keep_id;
DELETE FROM graph_templates t
USING (SELECT name, MIN(id) AS keep_id FROM graph_templates GROUP BY name) m
WHERE t.name = m.name AND t.id <> m.keep_id;

UPDATE series s SET data_query_id = m.keep_id
FROM (SELECT name, MIN(id) AS keep_id FROM data_queries GROUP BY name) m
JOIN data_queries q ON q.name = m.name
WHERE s.data_query_id = q.id AND q.id <> m.keep_id;
DELETE FROM data_queries q
USING (SELECT name, MIN(id) AS keep_id FROM data_queries GROUP BY name) m
WHERE q.name = m.name AND q.id <> m.keep_id;

CREATE UNIQUE INDEX IF NOT EXISTS host_templates_name_uidx ON host_templates(name);
CREATE UNIQUE INDEX IF NOT EXISTS graph_templates_name_uidx ON graph_templates(name);
CREATE UNIQUE INDEX IF NOT EXISTS data_queries_name_uidx ON data_queries(name);

COMMIT;
