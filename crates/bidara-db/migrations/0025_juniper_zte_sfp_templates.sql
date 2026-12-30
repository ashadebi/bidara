-- Bidara 0025: template Juniper Junos + ZTE ZXROS (bukan lagi
-- "framework") + graph template optical DOM/health, hasil walk nyata
-- 2026-12-30: Juniper MX204 (Junos 23.4R2-S8.7, sysObjectID
-- 1.3.6.1.4.1.2636.1.1.1.2.144), ZTE ZXCTN 6120H-S V5.10
-- (1.3.6.1.4.1.3902.3.100.8000.34), MikroTik CRS328 RouterOS 6.47.10
-- (SFP DOM mtxrOpticalTable). Discovery di-gate sysObjectID, jadi
-- template ini kosmetik/organisatoris: device Generic SNMP tetap
-- terdiscovery item vendornya.
BEGIN;

-- Rename ZTE framework -> ZTE ZXROS, FK device utuh. Bila baris
-- target sudah ada (mis. dibuat manual), arahkan device ke target
-- lalu hapus baris framework; selain itu rename di tempat.
UPDATE devices d SET host_template_id = t.id
FROM host_templates t, host_templates f
WHERE t.name = 'ZTE ZXROS' AND f.name = 'ZTE ZXROS (framework)'
  AND d.host_template_id = f.id;
DELETE FROM host_templates f
WHERE f.name = 'ZTE ZXROS (framework)'
  AND EXISTS (SELECT 1 FROM host_templates t WHERE t.name = 'ZTE ZXROS');
UPDATE host_templates SET name = 'ZTE ZXROS'
WHERE name = 'ZTE ZXROS (framework)';

INSERT INTO host_templates (name)
SELECT v.name FROM (VALUES
    ('Juniper Junos'),
    ('ZTE ZXROS')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM host_templates h WHERE h.name = v.name);

INSERT INTO graph_templates (name)
SELECT v.name FROM (VALUES
    ('Interface - Optical DOM (dBm)'),
    ('Juniper - Health'),
    ('ZTE - Health')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM graph_templates g WHERE g.name = v.name);

-- Data query kosmetik: rename ZTE framework, tambah Juniper.
UPDATE series s SET data_query_id = t.id
FROM data_queries t, data_queries f
WHERE t.name = 'Bidara - ZTE ZXROS discovery'
  AND f.name = 'Bidara - ZTE framework discovery'
  AND s.data_query_id = f.id;
DELETE FROM data_queries f
WHERE f.name = 'Bidara - ZTE framework discovery'
  AND EXISTS (SELECT 1 FROM data_queries t
              WHERE t.name = 'Bidara - ZTE ZXROS discovery');
UPDATE data_queries
SET name = 'Bidara - ZTE ZXROS discovery',
    xml_path = 'bidara://discovery/zte-zxros'
WHERE name = 'Bidara - ZTE framework discovery';

INSERT INTO data_queries (name, xml_path)
SELECT v.name, v.xml_path FROM (VALUES
    ('Bidara - Juniper Junos discovery', 'bidara://discovery/juniper'),
    ('Bidara - ZTE ZXROS discovery', 'bidara://discovery/zte-zxros')
) AS v(name, xml_path)
WHERE NOT EXISTS (SELECT 1 FROM data_queries q WHERE q.name = v.name);

COMMIT;
