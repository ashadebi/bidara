-- Bidara 0023: namespace legacy_data_source_id untuk data source lokal.
-- Bug: DS buatan Bidara memakai legacy_data_source_id = id DS sendiri,
-- padahal ruang legacy_id impor Cacti tumpang tindih (mis. DS lokal 199
-- vs DS impor legacy_id 199). INSERT poller item kena ON CONFLICT item
-- impor dan menimpa device/hostname/OID-nya, graph baru tidak punya
-- poller item sendiri. DS lokal sekarang memakai legacy = -id.
BEGIN;

-- Pulihkan poller item impor yang tertimpa graph lokal: device/hostname
-- dari DS-nya, OID dari series.poll_arg1.
UPDATE poller_items p
SET device_id = ds.device_id,
    hostname = d.hostname,
    arg1 = COALESCE(
        (SELECT NULLIF(s.poll_arg1, '') FROM series s
         WHERE s.data_source_id = ds.id AND s.name = p.rrd_name
         ORDER BY s.id LIMIT 1),
        p.arg1)
FROM data_sources ds
JOIN devices d ON d.id = ds.device_id
WHERE p.data_source_id = ds.id
  AND ds.legacy_id IS NOT NULL
  AND p.device_id IS DISTINCT FROM ds.device_id;

-- Pindahkan DS lokal ke namespace negatif.
UPDATE series s
SET legacy_data_source_id = -s.data_source_id
FROM data_sources ds
WHERE ds.id = s.data_source_id
  AND ds.legacy_id IS NULL
  AND s.legacy_data_source_id = s.data_source_id;

UPDATE poller_items p
SET legacy_data_source_id = -p.data_source_id
FROM data_sources ds
WHERE ds.id = p.data_source_id
  AND ds.legacy_id IS NULL
  AND p.legacy_data_source_id = p.data_source_id;

-- Backfill poller item SNMP yang hilang untuk series lokal ber-OID
-- (graph hasil Create Graphs yang item-nya tertelan konflik di atas).
INSERT INTO poller_items (legacy_data_source_id, data_source_id, device_id,
    action, hostname, rrd_name, rrd_step, arg1)
SELECT -ds.id, ds.id, ds.device_id, 0, d.hostname, s.name, 60, s.poll_arg1
FROM data_sources ds
JOIN devices d ON d.id = ds.device_id
JOIN series s ON s.data_source_id = ds.id
WHERE ds.legacy_id IS NULL
  AND s.poll_arg1 IS NOT NULL AND s.poll_arg1 <> ''
  AND NOT EXISTS (
      SELECT 1 FROM poller_items p
      WHERE p.data_source_id = ds.id AND p.rrd_name = s.name AND p.action = 0)
ON CONFLICT (legacy_data_source_id, rrd_name, action) DO NOTHING;

-- Backfill item Advanced Ping lokal yang hilang.
INSERT INTO poller_items (legacy_data_source_id, data_source_id, device_id,
    action, hostname, rrd_name, rrd_step, arg1)
SELECT -ds.id, ds.id, ds.device_id, 2, d.hostname, '', 60,
       '/var/www/new/scripts/ss_fping.php ss_fping ' || d.hostname || ' 20 ICMP'
FROM data_sources ds
JOIN devices d ON d.id = ds.device_id
WHERE ds.legacy_id IS NULL
  AND ds.name_cache LIKE '%Advanced Ping'
  AND NOT EXISTS (
      SELECT 1 FROM poller_items p
      WHERE p.data_source_id = ds.id AND p.action = 2)
ON CONFLICT (legacy_data_source_id, rrd_name, action) DO NOTHING;

COMMIT;
