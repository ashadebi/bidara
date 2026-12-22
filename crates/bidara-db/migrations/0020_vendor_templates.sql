-- Bidara 0020: template vendor (host/graph/data-query) untuk discovery
-- Create Graphs. MikroTik lengkap (MIKROTIK-MIB), Huawei/ZTE kerangka
-- MIB standar (OID privat dipetakan saat host nyata pertama di-walk).
BEGIN;

INSERT INTO host_templates (name)
SELECT v.name FROM (VALUES
    ('MikroTik RouterOS'),
    ('Huawei VRP (framework)'),
    ('ZTE ZXROS (framework)'),
    ('Generic SNMP')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM host_templates h WHERE h.name = v.name);

INSERT INTO graph_templates (name)
SELECT v.name FROM (VALUES
    ('Interface - Traffic (bits/sec)'),
    ('Interface - Status/Speed'),
    ('Host MIB - CPU Utilization'),
    ('Host MIB - Available Disk Space'),
    ('ucd/net - CPU Usage'),
    ('ucd/net - Memory Usage'),
    ('MikroTik - Health/Sessions'),
    ('MikroTik - Wireless'),
    ('MikroTik - Queues'),
    ('Routing - BGP/OSPF Peers')
) AS v(name)
WHERE NOT EXISTS (SELECT 1 FROM graph_templates g WHERE g.name = v.name);

INSERT INTO data_queries (name, xml_path)
SELECT v.name, v.xml_path FROM (VALUES
    ('Bidara - MikroTik RouterOS discovery', 'bidara://discovery/mikrotik'),
    ('Bidara - Generic SNMP discovery', 'bidara://discovery/generic'),
    ('Bidara - Huawei framework discovery', 'bidara://discovery/huawei-framework'),
    ('Bidara - ZTE framework discovery', 'bidara://discovery/zte-framework')
) AS v(name, xml_path)
WHERE NOT EXISTS (SELECT 1 FROM data_queries q WHERE q.name = v.name);

COMMIT;
